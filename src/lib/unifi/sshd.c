#include "unifi/sshd.h"
#include "unifi/syscfg.h"
#include "unifi/buf.h"
#include "unifi/log.h"

#include <stdlib.h>
#include <string.h>

/* This firmware's dropbear reads root's keys from here, and the management SSH
 * instance uses the very same file -- so we MERGE into it, never overwrite. */
#define SSHD_AUTHKEYS "/etc/dropbear/authorized_keys"
#define SSHD_HOSTKEY  "/etc/dropbear/dropbear_rsa_host_key"
#define SSHD_PIDFILE  "/var/run/dropbear.console.pid"

/* An authorized_keys line's 2nd whitespace field is the key blob; it is unique,
 * so the key is already installed iff that blob is a substring of the file. */
static int key_present(const char *authkeys, const char *line)
{
	const char *v = line;
	while (*v && *v != ' ') v++;          /* skip the type */
	while (*v == ' ') v++;
	const char *e = v;
	while (*e && *e != ' ' && *e != '\n') e++;
	if (e == v || !authkeys)
		return 0;
	char *blob = malloc((size_t)(e - v) + 1);
	if (!blob)
		return 1;                          /* fail safe: treat as present */
	memcpy(blob, v, (size_t)(e - v));
	blob[e - v] = 0;
	int found = strstr(authkeys, blob) != NULL;
	free(blob);
	return found;
}

int unifi_sshd_sync(unifi_platform *p, const char *system_cfg, int *state)
{
	if (!p || !system_cfg || !*system_cfg)
		return 0;

	unifi_cfg cfg;
	unifi_cfg_parse(system_cfg, &cfg);

	const char *status = unifi_cfg_get(&cfg, "sshd.status");
	if (!status || strcmp(status, "enabled") != 0) {
		unifi_cfg_free(&cfg);
		return 0;    /* SSH off (or not pushed): leave :22 alone */
	}

	/* Collect each enabled authorized key as a full authorized_keys line. */
	int idx[16];
	int n = unifi_cfg_indices(&cfg, "sshd.auth.key", idx, 16);
	unifi_buf want;
	unifi_buf_init(&want);
	for (int i = 0; i < n; i++) {
		const char *st = unifi_cfg_getf(&cfg, "sshd.auth.key.%d.status", idx[i]);
		if (st && strcmp(st, "enabled") != 0)
			continue;
		const char *type = unifi_cfg_getf(&cfg, "sshd.auth.key.%d.type", idx[i]);
		const char *val  = unifi_cfg_getf(&cfg, "sshd.auth.key.%d.value", idx[i]);
		const char *com  = unifi_cfg_getf(&cfg, "sshd.auth.key.%d.comment", idx[i]);
		if (!type || !*type || !val || !*val)
			continue;
		unifi_buf_printf(&want, "%s %s %s\n", type, val, (com && *com) ? com : "unifi");
	}
	unifi_cfg_free(&cfg);

	if (want.len == 0) {
		unifi_buf_free(&want);
		return 0;
	}

	/* Merge into authorized_keys, preserving every existing key (our own!). */
	char *cur = p->read_file ? p->read_file(p, SSHD_AUTHKEYS, NULL) : NULL;
	unifi_buf out;
	unifi_buf_init(&out);
	if (cur && *cur) {
		unifi_buf_puts(&out, cur);
		if (out.data[out.len - 1] != '\n')
			unifi_buf_putc(&out, '\n');
	}

	int added = 0;
	char *copy = malloc(want.len + 1);
	if (copy) {
		memcpy(copy, want.data, want.len);
		copy[want.len] = 0;
		for (char *ln = strtok(copy, "\n"); ln; ln = strtok(NULL, "\n")) {
			if (key_present(cur, ln))
				continue;
			unifi_buf_puts(&out, ln);
			unifi_buf_putc(&out, '\n');
			added++;
		}
		free(copy);
	}
	free(cur);

	if (added && p->write_file) {
		p->write_file(p, SSHD_AUTHKEYS, out.data, out.len, 0600);
		unifi_info("sshd: installed %d controller SSH key(s)", added);
	}
	unifi_buf_free(&out);
	unifi_buf_free(&want);

	/* Start a dropbear on :22 once -- the console connects there -- leaving the
	 * management SSH instance on its own port untouched. Key-only (-s): the
	 * warpgate authenticates with its key, and no password login should ever be
	 * reachable on :22. */
	int started = 0;
	if (state && !*state) {
		*state = 1;
		char *listening = p->run_capture
		                      ? p->run_capture(p, "netstat -ltn 2>/dev/null")
		                      : NULL;
		int up = (listening && strstr(listening, ":22 ")) ? 1 : 0;
		free(listening);
		if (!up) {
			unifi_platform_run(p, "dropbear -p 22 -s -r %s -P %s",
			                   SSHD_HOSTKEY, SSHD_PIDFILE);
			unifi_info("sshd: started console dropbear on :22");
			started = 1;
		}
	}
	return started;
}
