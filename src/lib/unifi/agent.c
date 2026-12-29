#include "unifi/agent.h"
#include "unifi/client.h"
#include "unifi/apply.h"
#include "unifi/command.h"
#include "unifi/sshd.h"
#include "unifi/plan.h"
#include "unifi/syscfg.h"
#include "unifi/discovery.h"
#include "unifi/log.h"

#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <stdio.h>
#include <unistd.h>
#include <time.h>

struct unifi_agent {
	unifi_platform *p;        /* borrowed */
	unifi_client   *client;

	uint8_t  mac[6];
	uint32_t ip;
	char    *hostname;
	char    *model;
	char    *version;

	int   every_sec;
	int   iterations;
	int   broadcast;
	int   apply;
	int   adopt_port;

	char *dump_cfg;
	char *save_authkey;

	char *applied_cfg;        /* currently-applied system_cfg text (owned) */
	char *last_good_cfg;      /* last config confirmed to reach the controller */
	char *rejected_cfg;       /* a config we reverted away from; don't re-apply */
	char *applied_blocklist;  /* block list already actuated (newline MACs) */
	int   consec_fail;        /* consecutive inform failures (for auto-revert) */
	int   authkey_saved;
	int   sshd_state;         /* 1 once the console :22 dropbear was started */
	time_t start;
};

/* Auto-revert after this many consecutive inform failures following a config
 * change: a run of failures right after a change is the signal that the change
 * broke management. */
#define UNIFI_REVERT_FAILS 3

static char *dupopt(const char *s) { return s ? strdup(s) : NULL; }

/* Report the device's real uptime. Prefer the platform (monotonic /proc/uptime)
 * so an NTP clock step after boot can't inflate it; fall back to wall-clock. */
static uint32_t agent_uptime(const unifi_agent *a)
{
	if (a->p->uptime) {
		uint32_t u = a->p->uptime(a->p);
		if (u)
			return u;
	}
	return (uint32_t)(time(NULL) - a->start);
}

static int mac_is_zero(const uint8_t m[6])
{
	for (int i = 0; i < 6; i++)
		if (m[i])
			return 0;
	return 1;
}

/* Parse a system_cfg, compute its plan, and apply or revert it. */
static void act(unifi_platform *p, const char *cfg_text, int revert)
{
	unifi_cfg c;
	unifi_cfg_parse(cfg_text, &c);
	unifi_plan pl;
	unifi_plan_compute(&c, &pl);
	if (revert)
		unifi_revert(p, &pl);
	else
		unifi_apply(p, &pl);
	unifi_cfg_free(&c);
}

/* Move the live config from old_text to new_text by actuating only the delta,
 * so unchanged radios (and their clients and child vifs) are left untouched. */
static void reconcile_cfg(unifi_platform *p, const char *old_text, const char *new_text)
{
	unifi_cfg oc, nc;
	unifi_cfg_parse(old_text, &oc);
	unifi_cfg_parse(new_text, &nc);
	unifi_plan op, np;
	unifi_plan_compute(&oc, &op);
	unifi_plan_compute(&nc, &np);
	unifi_reconcile(p, &op, &np);
	unifi_cfg_free(&oc);
	unifi_cfg_free(&nc);
}

unifi_agent *unifi_agent_new(const unifi_agent_opts *o, unifi_platform *p)
{
	unifi_agent *a = calloc(1, sizeof *a);
	if (!a)
		return NULL;
	a->p = p;
	a->every_sec = o->every_sec;   /* 0 = no delay; the app sets its own default */
	a->iterations = o->iterations;
	a->broadcast = o->broadcast;
	a->apply = o->apply;
	a->adopt_port = o->adopt_port > 0 ? o->adopt_port : 22;
	a->dump_cfg = dupopt(o->dump_cfg);
	a->save_authkey = dupopt(o->save_authkey);
	a->hostname = strdup(o->hostname && *o->hostname ? o->hostname : "ax10");
	a->model = strdup(o->model && *o->model ? o->model : "U7LT");
	a->version = strdup(o->version && *o->version ? o->version : "6.8.2.15592");

	/* Resolve identity (via the platform when not given). */
	const char *iface = o->mac_iface && *o->mac_iface ? o->mac_iface : "eth0";
	memcpy(a->mac, o->mac, 6);
	if (mac_is_zero(a->mac) && p->get_mac && p->get_mac(p, iface, a->mac) != 0) {
		unifi_error("agent: cannot read MAC of %s", iface);
		unifi_agent_free(a);
		return NULL;
	}
	a->ip = o->ip;
	if (a->ip == 0 && p->get_ipv4)
		a->ip = p->get_ipv4(p, iface);

	char macstr[18];
	snprintf(macstr, sizeof macstr, "%02x:%02x:%02x:%02x:%02x:%02x",
	         a->mac[0], a->mac[1], a->mac[2], a->mac[3], a->mac[4], a->mac[5]);
	unifi_info("agent: identity MAC %s ip %u.%u.%u.%u", macstr,
	           (a->ip) & 0xff, (a->ip >> 8) & 0xff, (a->ip >> 16) & 0xff, (a->ip >> 24) & 0xff);

	unifi_client_opts co = {0};
	memcpy(co.mac, a->mac, 6);
	co.ip = a->ip;
	co.mac_iface = iface;      /* let the client keep the reported IP live */
	co.hostname = a->hostname;
	co.model = a->model;
	co.version = a->version;
	co.url = o->url;
	co.authkey_hex = o->authkey_hex;
	a->client = unifi_client_new(&co);
	if (!a->client) {
		unifi_agent_free(a);
		return NULL;
	}

	/* Seed the "already applied" config so we don't re-apply what is live. */
	if (o->applied_cfg_seed && p->read_file) {
		char *seed = p->read_file(p, o->applied_cfg_seed, NULL);
		if (seed && *seed) {
			a->applied_cfg = seed;
			unifi_info("agent: seeded applied-cfg from %s (%zu bytes)",
			           o->applied_cfg_seed, strlen(seed));
		} else {
			free(seed);
		}
	}

	/* Bootstrap: apply a stored config before the controller answers, so Wi-Fi
	 * is up immediately and offline-capable. The inform loop then syncs. */
	if (o->bootstrap_cfg && a->apply && p->read_file) {
		char *boot = p->read_file(p, o->bootstrap_cfg, NULL);
		if (boot && *boot && (!a->applied_cfg || strcmp(boot, a->applied_cfg) != 0)) {
			unifi_info("agent: bootstrap applying stored config %s", o->bootstrap_cfg);
			act(p, boot, 0);
			free(a->applied_cfg);
			a->applied_cfg = boot;
		} else {
			free(boot);
		}
	}

	/* Seed the client's config view so client reporting (vap_table) works
	 * immediately, before the controller re-pushes system_cfg. */
	if (a->applied_cfg)
		unifi_client_set_system_cfg(a->client, a->applied_cfg);

	a->start = time(NULL);
	return a;
}

static void broadcast_once(unifi_agent *a, uint32_t seq)
{
	unifi_disc_info d = {0};
	memcpy(d.mac, a->mac, 6);
	d.ip = a->ip;
	d.hostname = a->hostname;
	d.model = a->model;
	d.version = a->version;
	d.uptime = agent_uptime(a);
	d.seq = seq;
	d.adopt_port = a->adopt_port;

	uint8_t *pkt = NULL;
	long n = unifi_discovery_build(&d, &pkt);
	if (n < 0)
		return;
	if (a->p->udp_send) {
		a->p->udp_send(a->p, a->ip, "255.255.255.255", UNIFI_DISCOVERY_PORT, pkt, (size_t)n);
		a->p->udp_send(a->p, a->ip, "233.89.188.1", UNIFI_DISCOVERY_PORT, pkt, (size_t)n);
	}
	free(pkt);
}

/* Fold one inform's outcome into persistence + apply state. Returns 1 if it
 * changed the live config (applied or reconciled a new one), else 0. */
static int post_inform(unifi_agent *a)
{
	/* Persist the adopt key once. */
	const char *ak = unifi_client_authkey_hex(a->client);
	if (ak && a->save_authkey && !a->authkey_saved) {
		char line[64];
		int n = snprintf(line, sizeof line, "%s\n", ak);
		unifi_platform_write_file(a->p, a->save_authkey, line, (size_t)n, 0600);
		a->authkey_saved = 1;
		unifi_info("agent: saved adopt key to %s", a->save_authkey);
	}

	if (!a->apply)
		return 0;
	const char *cfg = unifi_client_system_cfg(a->client);
	if (!cfg)
		return 0;
	/* A config different from the one we last rejected clears the rejection. */
	if (a->rejected_cfg && strcmp(cfg, a->rejected_cfg) != 0) {
		free(a->rejected_cfg);
		a->rejected_cfg = NULL;
	}
	if (a->applied_cfg && strcmp(cfg, a->applied_cfg) == 0)
		return 0;               /* already in sync */
	if (a->rejected_cfg)
		return 0;               /* controller still pushing the known-bad cfg */

	if (a->dump_cfg)
		unifi_platform_write_file(a->p, a->dump_cfg, cfg, strlen(cfg), 0600);
	if (a->applied_cfg) {
		unifi_info("agent: reconciling to pushed config (delta only)");
		reconcile_cfg(a->p, a->applied_cfg, cfg);
	} else {
		act(a->p, cfg, 0);      /* first config: full apply */
	}
	free(a->applied_cfg);
	a->applied_cfg = strdup(cfg);
	unifi_info("agent: applied pushed config");
	return 1;
}

/* The managed VAP ifnames of a config (wl0.1, wl1.1, ...), where the live
 * hostapd control sockets are, so client-control reaches every BSS. */
static int plan_vap_ifnames(const char *cfg_text, char out[][16], int max)
{
	unifi_cfg c;
	unifi_cfg_parse(cfg_text, &c);
	unifi_plan pl;
	unifi_plan_compute(&c, &pl);
	int n = 0;
	for (int i = 0; i < pl.nvap && n < max; i++)
		if (pl.vaps[i].ifname[0])
			snprintf(out[n++], 16, "%s", pl.vaps[i].ifname);
	unifi_cfg_free(&c);
	return n;
}

/* Is mac one of the newline-separated entries of list (case-insensitive)? */
static int list_has(const char *list, const char *mac)
{
	if (!list)
		return 0;
	char *copy = strdup(list);
	if (!copy)
		return 0;
	int found = 0;
	char *sv = NULL;
	for (char *ln = strtok_r(copy, "\r\n", &sv); ln && !found; ln = strtok_r(NULL, "\r\n", &sv))
		if (strcasecmp(ln, mac) == 0)
			found = 1;
	free(copy);
	return found;
}

/* Converge the live deny ACLs to the controller's desired block list: block
 * each newly-listed MAC, unblock each one that dropped off. */
static void reconcile_blocklist(unifi_agent *a, const char *const *vaps, int nv)
{
	const char *want = unifi_client_blocked_sta(a->client);
	if (want) {
		char *copy = strdup(want);
		char *sv = NULL;
		for (char *ln = strtok_r(copy, "\r\n", &sv); ln; ln = strtok_r(NULL, "\r\n", &sv))
			if (unifi_mac_valid(ln) && !list_has(a->applied_blocklist, ln)) {
				unifi_info("agent: blocking client %s", ln);
				unifi_cmd_block(a->p, vaps, nv, ln);
			}
		free(copy);
	}
	if (a->applied_blocklist) {
		char *copy = strdup(a->applied_blocklist);
		char *sv = NULL;
		for (char *ln = strtok_r(copy, "\r\n", &sv); ln; ln = strtok_r(NULL, "\r\n", &sv))
			if (unifi_mac_valid(ln) && !list_has(want, ln)) {
				unifi_info("agent: unblocking client %s", ln);
				unifi_cmd_unblock(a->p, vaps, nv, ln);
			}
		free(copy);
	}
	free(a->applied_blocklist);
	a->applied_blocklist = want ? strdup(want) : NULL;
}

/* Actuate the controller's client-control: one-shot kick/block/unblock plus the
 * persistent block list, across the current config's VAPs. */
static void apply_commands(unifi_agent *a)
{
	if (!a->apply || !a->applied_cfg)
		return;
	char ifbuf[UNIFI_MAX_VAP][16];
	int nv = plan_vap_ifnames(a->applied_cfg, ifbuf, UNIFI_MAX_VAP);
	if (nv == 0)
		return;
	const char *vaps[UNIFI_MAX_VAP];
	for (int i = 0; i < nv; i++)
		vaps[i] = ifbuf[i];

	char cmd[24], mac[20];
	if (unifi_client_take_command(a->client, cmd, sizeof cmd, mac, sizeof mac)) {
		if (strcmp(cmd, "kick-sta") == 0) {
			unifi_info("agent: kick %s", mac);
			unifi_cmd_kick(a->p, vaps, nv, mac);
		} else if (strcmp(cmd, "block-sta") == 0) {
			unifi_info("agent: block %s", mac);
			unifi_cmd_block(a->p, vaps, nv, mac);
		} else if (strcmp(cmd, "unblock-sta") == 0) {
			unifi_info("agent: unblock %s", mac);
			unifi_cmd_unblock(a->p, vaps, nv, mac);
		}
	}
	reconcile_blocklist(a, vaps, nv);
}

/* Relaunch any managed radio whose hostapd has died. Computes the plan from the
 * live config, like apply_commands does, and defers the actual check to
 * unifi_heal_radios (which leaves healthy radios untouched). */
static void heal_radios(unifi_agent *a)
{
	if (!a->apply || !a->applied_cfg)
		return;
	unifi_cfg c;
	unifi_cfg_parse(a->applied_cfg, &c);
	unifi_plan pl;
	unifi_plan_compute(&c, &pl);
	unifi_heal_radios(a->p, &pl);
	unifi_cfg_free(&c);
}

int unifi_agent_run(unifi_agent *a)
{
	for (int i = 0; a->iterations == 0 || i < a->iterations; i++) {
		if (a->broadcast)
			broadcast_once(a, (uint32_t)(i + 1));

		uint32_t uptime = agent_uptime(a);
		int st = unifi_client_inform(a->client, a->p, uptime);
		if (st < 0)
			unifi_warn("agent: inform #%d transport error", i);
		else if (st != 200)
			unifi_info("agent: inform #%d -> HTTP %d", i, st);
		/* changed == this round altered the live config (so it isn't vetted
		 * yet); a success on an unchanged config is what confirms last-good. */
		int changed = post_inform(a);
		apply_commands(a);

		/* Liveness watchdog: relaunch a radio's hostapd if it has crashed. Skip
		 * the first iteration and any round that just (re)applied config -- a
		 * just-launched hostapd may not be in the process list yet, and
		 * relaunching it would collide on its control socket. In steady state
		 * this recovers a dead radio within one inform. */
		if (i > 0 && !changed)
			heal_radios(a);

		/* Console Terminal: install the controller's SSH key + a :22 listener. */
		if (a->apply)
			unifi_sshd_sync(a->p, unifi_client_system_cfg(a->client), &a->sshd_state);

		/* Controller "Restart" (console) -> reboot. Ignore a reboot request that
		 * arrives in the first couple of minutes after boot: it is almost
		 * certainly a stale command the controller has not cleared yet, and
		 * acting on it would risk a reboot loop (we hold no cross-reboot state). */
		if (a->apply && unifi_client_take_reboot(a->client)) {
			if (uptime < 120) {
				unifi_info("agent: ignoring reboot command (%us uptime -- likely stale)", uptime);
			} else {
				unifi_info("agent: controller requested reboot -- rebooting now");
				unifi_platform_run(a->p, "reboot");
				break;
			}
		}

		if (st == 200) {
			a->consec_fail = 0;
			/* This inform rode the config that was live *before* this round, so
			 * a success confirms that one -- not a config we only just applied
			 * (which the next inform will vet). */
			if (!changed && a->applied_cfg &&
			    (!a->last_good_cfg || strcmp(a->last_good_cfg, a->applied_cfg) != 0)) {
				free(a->last_good_cfg);
				a->last_good_cfg = strdup(a->applied_cfg);
			}
		} else if (++a->consec_fail >= UNIFI_REVERT_FAILS && a->apply &&
		           a->applied_cfg && a->last_good_cfg &&
		           strcmp(a->applied_cfg, a->last_good_cfg) != 0) {
			unifi_warn("agent: %d informs failed after a config change; "
			           "auto-reverting to last-good config", a->consec_fail);
			reconcile_cfg(a->p, a->applied_cfg, a->last_good_cfg);
			free(a->rejected_cfg);
			a->rejected_cfg = strdup(a->applied_cfg);   /* refuse to re-apply it */
			free(a->applied_cfg);
			a->applied_cfg = strdup(a->last_good_cfg);
			unifi_client_set_system_cfg(a->client, a->last_good_cfg);
			a->consec_fail = 0;
		}

		if (a->iterations == 0 || i < a->iterations - 1)
			if (a->every_sec > 0)
				sleep((unsigned)a->every_sec);
	}
	return 0;
}

void unifi_agent_free(unifi_agent *a)
{
	if (!a)
		return;
	unifi_client_free(a->client);
	free(a->hostname);
	free(a->model);
	free(a->version);
	free(a->dump_cfg);
	free(a->save_authkey);
	free(a->applied_cfg);
	free(a->last_good_cfg);
	free(a->rejected_cfg);
	free(a->applied_blocklist);
	free(a);
}
