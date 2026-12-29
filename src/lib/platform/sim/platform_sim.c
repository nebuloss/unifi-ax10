/* platform_sim.c - the simulation backend of the platform HAL.
 *
 * Touches no hardware: run()/write_file()/udp_send() are recorded (and
 * retrievable for assertions), get_mac()/get_ipv4() return canned values, and
 * http_post() is a tiny in-process UniFi controller that decrypts the device's
 * informs and returns the scripted replies in order (then repeats the last),
 * performing the adopt re-key just like a real controller. Lets the whole
 * agent - discovery, inform, adopt, plan, apply - run and be tested on the host
 * with no device. */
#include "unifi/platform.h"
#include "unifi/inform.h"
#include "unifi/crypto.h"
#include "unifi/syscfg.h"
#include "unifi/json.h"
#include "unifi/buf.h"

#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <arpa/inet.h>

typedef struct {
	uint8_t      mac[6];
	uint32_t     ip;
	uint32_t     uptime;      /* reported uptime (tests set this; 0 = default) */

	char       **cmds;        /* recorded run/write/udp calls */
	int          ncmd;
	int          capcmd;

	const char **replies;     /* borrowed scripted controller replies */
	int          nreplies;
	int          reply_idx;

	char        *last_inform; /* decrypted plaintext of the last inform, owned */

	uint8_t      key[UNIFI_KEY_LEN];  /* controller's current key */
} sim_ctx;

static const char *SIM_NOOP =
	"{\"_type\":\"noop\",\"server_time_in_utc\":\"0\",\"interval\":10}";

static void record(sim_ctx *s, const char *str)
{
	if (s->ncmd >= s->capcmd) {
		s->capcmd = s->capcmd * 2 + 16;
		s->cmds = realloc(s->cmds, (size_t)s->capcmd * sizeof(char *));
		if (!s->cmds)
			abort();
	}
	s->cmds[s->ncmd++] = strdup(str);
}

/* --- recorded operations --------------------------------------------------- */

static int sim_run(unifi_platform *p, const char *cmd)
{
	record(p->ctx, cmd);
	return 0;
}

static int sim_write_file(unifi_platform *p, const char *path,
                          const void *data, size_t n, int mode)
{
	(void)data;
	char line[256];
	snprintf(line, sizeof line, "write_file %s (%zu bytes, mode %o)", path, n, (unsigned)mode);
	record(p->ctx, line);
	return 0;
}

static char *sim_read_file(unifi_platform *p, const char *path, size_t *len)
{
	(void)p;
	/* Config input is data, not hardware - read it from disk so a simulated
	 * run can exercise bootstrap/apply against a real .cfg file. */
	FILE *f = fopen(path, "rb");
	if (!f) {
		if (len)
			*len = 0;
		return NULL;
	}
	unifi_buf b;
	unifi_buf_init(&b);
	unsigned char tmp[4096];
	size_t r;
	while ((r = fread(tmp, 1, sizeof tmp, f)) > 0)
		unifi_buf_append(&b, tmp, r);
	fclose(f);
	if (len)
		*len = b.len;
	return unifi_buf_steal(&b);
}

static int sim_get_mac(unifi_platform *p, const char *iface, uint8_t mac[6])
{
	(void)iface;
	memcpy(mac, ((sim_ctx *)p->ctx)->mac, 6);
	return 0;
}

static uint32_t sim_get_ipv4(unifi_platform *p, const char *iface)
{
	(void)iface;
	return ((sim_ctx *)p->ctx)->ip;
}

static int sim_udp_send(unifi_platform *p, uint32_t src_ip, const char *dst_ip,
                        int port, const uint8_t *pkt, size_t n)
{
	(void)src_ip;
	(void)pkt;
	char line[128];
	snprintf(line, sizeof line, "udp_send %s:%d (%zu bytes)", dst_ip, port, n);
	record(p->ctx, line);
	return 0;
}

/* --- fake controller ------------------------------------------------------- */

static const char *next_reply(sim_ctx *s)
{
	if (s->nreplies == 0)
		return SIM_NOOP;
	int idx = (s->reply_idx < s->nreplies) ? s->reply_idx : s->nreplies - 1;
	if (s->reply_idx < s->nreplies)
		s->reply_idx++;
	return s->replies[idx];
}

static int sim_http_post(unifi_platform *p, const char *url,
                         const uint8_t *body, size_t blen,
                         int *status, uint8_t **resp, size_t *resplen)
{
	(void)url;
	sim_ctx *s = p->ctx;
	*status = -1;
	*resp = NULL;
	*resplen = 0;
	if (blen < UNIFI_INFORM_HDR_LEN)
		return -1;

	/* Decrypt the device's inform and keep the plaintext for introspection. */
	uint8_t *pt = NULL;
	long pl = unifi_inform_decode(body, blen, s->key, &pt);
	if (pl >= 0) {
		free(s->last_inform);
		s->last_inform = malloc((size_t)pl + 1);
		if (s->last_inform) {
			memcpy(s->last_inform, pt, (size_t)pl);
			s->last_inform[pl] = '\0';
		}
		free(pt);
	}

	const char *reply = next_reply(s);
	int req_gcm = (body[15] & 0x08) ? 1 : 0;   /* mirror the device's cipher */
	uint8_t mac[6];
	memcpy(mac, body + 8, 6);

	uint8_t *frame = NULL;
	long fl = unifi_inform_encode(mac, (const uint8_t *)reply, strlen(reply),
	                              s->key, req_gcm, &frame);
	if (fl < 0)
		return -1;
	*status = 200;
	*resp = frame;
	*resplen = (size_t)fl;

	/* Adoption: once we hand out an authkey, switch our key for the next round
	 * (the device switches too), exactly as a real controller does. */
	char *mgmt = unifi_json_string(reply, "mgmt_cfg");
	if (mgmt) {
		unifi_cfg mc;
		unifi_cfg_parse(mgmt, &mc);
		const char *ak = unifi_cfg_get(&mc, "authkey");
		if (ak && *ak) {
			uint8_t nk[UNIFI_KEY_LEN];
			if (unifi_key_from_hex(ak, nk) == 0)
				memcpy(s->key, nk, UNIFI_KEY_LEN);
		}
		unifi_cfg_free(&mc);
		free(mgmt);
	}
	return 0;
}

static char *sim_run_capture(unifi_platform *p, const char *cmd)
{
	sim_ctx *s = p->ctx;
	/* Model 'ps' well enough for the liveness watchdog: report the hostapd
	 * processes the agent has launched (recorded run() commands beginning with
	 * "hostapd -B "), so a radio that was started reads as alive and is not
	 * relaunched. Kills are not modeled -- no test stops a radio then probes
	 * liveness. Captures are not recorded, so the command log the assertions use
	 * stays limited to mutating operations. */
	if (cmd && strncmp(cmd, "ps", 2) == 0 && (cmd[2] == ' ' || cmd[2] == '\0')) {
		unifi_buf b;
		unifi_buf_init(&b);
		for (int i = 0; i < s->ncmd; i++)
			if (strncmp(s->cmds[i], "hostapd -B ", 11) == 0)
				unifi_buf_printf(&b, "%d root 0 S %s\n", 1000 + i, s->cmds[i]);
		char *out = unifi_buf_steal(&b);
		return out ? out : strdup("");
	}
	/* The sim has no Wi-Fi; other collection finds no stations/RF data. */
	return strdup("");
}

static uint32_t sim_uptime(unifi_platform *p)
{
	uint32_t u = ((sim_ctx *)p->ctx)->uptime;
	return u ? u : 100000;   /* default: well past the agent's early-boot guard */
}

static void sim_destroy(unifi_platform *p)
{
	sim_ctx *s = p->ctx;
	if (s) {
		for (int i = 0; i < s->ncmd; i++)
			free(s->cmds[i]);
		free(s->cmds);
		free(s->last_inform);
		free(s);
	}
	free(p);
}

unifi_platform *unifi_platform_sim_new(const unifi_sim_opts *opts)
{
	unifi_platform *p = calloc(1, sizeof *p);
	sim_ctx *s = calloc(1, sizeof *s);
	if (!p || !s) {
		free(p);
		free(s);
		return NULL;
	}

	const char *mac = (opts && opts->mac) ? opts->mac : "9c:53:22:00:00:01";
	unsigned v[6] = {0};
	sscanf(mac, "%2x:%2x:%2x:%2x:%2x:%2x", &v[0], &v[1], &v[2], &v[3], &v[4], &v[5]);
	for (int i = 0; i < 6; i++)
		s->mac[i] = (uint8_t)v[i];
	s->ip = inet_addr((opts && opts->ipv4) ? opts->ipv4 : "10.0.0.154");
	if (opts) {
		s->replies = opts->replies;
		s->nreplies = opts->nreplies;
		s->uptime = opts->uptime;
	}
	unifi_default_key(s->key);   /* controller starts with the pre-adopt key */

	p->ctx = s;
	p->run = sim_run;
	p->write_file = sim_write_file;
	p->read_file = sim_read_file;
	p->get_mac = sim_get_mac;
	p->get_ipv4 = sim_get_ipv4;
	p->http_post = sim_http_post;
	p->udp_send = sim_udp_send;
	p->run_capture = sim_run_capture;
	p->uptime = sim_uptime;
	p->destroy = sim_destroy;
	return p;
}

int unifi_sim_command_count(unifi_platform *p)
{
	return ((sim_ctx *)p->ctx)->ncmd;
}

const char *unifi_sim_command(unifi_platform *p, int i)
{
	sim_ctx *s = p->ctx;
	return (i >= 0 && i < s->ncmd) ? s->cmds[i] : NULL;
}

const char *unifi_sim_last_inform(unifi_platform *p)
{
	return p ? ((sim_ctx *)p->ctx)->last_inform : NULL;
}
