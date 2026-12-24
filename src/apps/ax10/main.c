/* ax10 - native UniFi device agent for the TP-Link Archer AX10.
 *
 * Thin wiring over libunifi: parse args, pick a platform backend (real device,
 * or --sim), and run the agent. Subcommands run library logic directly for
 * validation against the Go reference:
 *   ax10 selftest             AES-CBC/GCM + zlib + inform round-trip
 *   ax10 plan     <cfg>       print the computed plan
 *   ax10 hostapd  <cfg> <wlN> print the hostapd.conf for a radio
 */
#define _GNU_SOURCE
#include "unifi/agent.h"
#include "unifi/platform.h"
#include "unifi/plan.h"
#include "unifi/hostapd.h"
#include "unifi/syscfg.h"
#include "unifi/inform.h"
#include "unifi/crypto.h"
#include "unifi/collect.h"
#include "unifi/log.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>

static char *read_whole(const char *path)
{
	FILE *f = fopen(path, "rb");
	if (!f) {
		fprintf(stderr, "open %s failed\n", path);
		exit(1);
	}
	char *buf = NULL;
	size_t len = 0, cap = 0, r;
	char t[4096];
	while ((r = fread(t, 1, sizeof t, f)) > 0) {
		if (len + r + 1 > cap) {
			cap = (len + r + 1) * 2;
			buf = realloc(buf, cap);
		}
		memcpy(buf + len, t, r);
		len += r;
	}
	fclose(f);
	if (!buf)
		buf = calloc(1, 1);
	buf[len] = 0;
	return buf;
}

/* --- subcommands ----------------------------------------------------------- */

static int cmd_selftest(void)
{
	uint8_t key[UNIFI_KEY_LEN];
	unifi_default_key(key);
	uint8_t mac[6] = {0x9c, 0x53, 0x22, 0x00, 0x00, 0x01};
	const char *msg = "{\"_type\":\"selftest\",\"hello\":\"ax10\"}";
	for (int gcm = 0; gcm <= 1; gcm++) {
		uint8_t *frame = NULL;
		long fl = unifi_inform_encode(mac, (const uint8_t *)msg, strlen(msg), key, gcm, &frame);
		if (fl < 0) {
			fprintf(stderr, "encode %s failed\n", gcm ? "gcm" : "cbc");
			return 1;
		}
		uint8_t *pt = NULL;
		long pl = unifi_inform_decode(frame, (size_t)fl, key, &pt);
		if (pl < 0 || (size_t)pl != strlen(msg) || memcmp(pt, msg, (size_t)pl) != 0) {
			fprintf(stderr, "roundtrip %s mismatch\n", gcm ? "gcm" : "cbc");
			return 1;
		}
		printf("selftest %s: OK (frame %ld bytes)\n", gcm ? "gcm" : "cbc", fl);
		free(frame);
		free(pt);
	}
	return 0;
}

static int cmd_plan(const char *path)
{
	char *txt = read_whole(path);
	unifi_cfg c;
	unifi_cfg_parse(txt, &c);
	unifi_plan pl;
	unifi_plan_compute(&c, &pl);
	printf("VLAN subifs:\n");
	for (int i = 0; i < pl.nsubif; i++)
		printf("  %s (vid %d on %s)\n", pl.subifs[i].name, pl.subifs[i].vid, pl.subifs[i].parent);
	printf("VIDs:");
	for (int i = 0; i < pl.nvid; i++)
		printf(" %d", pl.vids[i]);
	printf("\nVAPs:\n");
	for (int i = 0; i < pl.nvap; i++)
		printf("  %-8s ssid=%-16s %s -> %-7s (%s) %-10s psk=%s bridge=%s\n",
		       pl.vaps[i].devname, pl.vaps[i].ssid, pl.vaps[i].band, pl.vaps[i].ifname,
		       pl.vaps[i].radio, pl.vaps[i].security, pl.vaps[i].has_psk ? "(set)" : "-",
		       pl.vaps[i].bridge);
	if (pl.notes[0])
		printf("notes:\n%s", pl.notes);
	unifi_cfg_free(&c);
	free(txt);
	return 0;
}

static int cmd_collect(int n, char **ifs)
{
	unifi_platform *p = unifi_platform_ax10_new();
	if (!p) { fprintf(stderr, "platform create failed\n"); return 1; }
	int total = 0;
	printf("{\"vap_table\":[");
	for (int i = 0; i < n; i++) {
		unifi_radio_state rs;
		unifi_collect_radio(p, ifs[i], &rs);
		const char *radio = (rs.freq_mhz >= 4000 || rs.channel >= 36) ? "na" : "ng";
		if (i) printf(",");
		printf("{\"name\":\"%s\",\"essid\":\"%s\",\"bssid\":\"%s\",\"radio\":\"%s\","
		       "\"channel\":%d,\"num_sta\":%d,\"sta_table\":[",
		       ifs[i], rs.ssid, rs.bssid, radio, rs.channel, rs.nsta);
		for (int k = 0; k < rs.nsta; k++) {
			const unifi_station *st = &rs.stations[k];
			if (k) printf(",");
			printf("{\"mac\":\"%s\",\"rssi\":%d,\"signal\":%d,\"noise\":%d,"
			       "\"tx_rate\":%.1f,\"rx_rate\":%.1f,\"idletime\":%d,\"uptime\":%d,"
			       "\"tx_bytes\":%llu,\"rx_bytes\":%llu,\"tx_packets\":%llu,"
			       "\"rx_packets\":%llu,\"tx_retries\":%llu,\"tx_failed\":%llu}",
			       st->mac, st->signal - st->noise, st->signal, st->noise,
			       st->tx_rate, st->rx_rate, st->inact_ms / 1000, st->conn_sec,
			       st->tx_bytes, st->rx_bytes, st->tx_packets, st->rx_packets,
			       st->tx_retries, st->tx_failed);
		}
		printf("]}");
		total += rs.nsta;
		unifi_radio_state_free(&rs);
	}
	printf("],\"num_sta\":%d}\n", total);
	p->destroy(p);
	return 0;
}

static int cmd_hostapd(const char *path, const char *radio)
{
	char *txt = read_whole(path);
	unifi_cfg c;
	unifi_cfg_parse(txt, &c);
	unifi_plan pl;
	unifi_plan_compute(&c, &pl);
	char *conf = unifi_hostapd_conf(&pl, radio);
	if (!conf) {
		fprintf(stderr, "no managed VAPs on %s\n", radio);
		return 1;
	}
	fputs(conf, stdout);
	free(conf);
	unifi_cfg_free(&c);
	free(txt);
	return 0;
}

/* --- agent ----------------------------------------------------------------- */

static const char *argval(int argc, char **argv, int *i)
{
	if (*i + 1 >= argc) {
		fprintf(stderr, "missing value for %s\n", argv[*i]);
		exit(1);
	}
	return argv[++(*i)];
}

static void usage(void)
{
	printf("usage: ax10 [--sim] [-url U] [-key HEX | -key-file F] [-mac M | -mac-iface I] [-ip A]\n"
	       "            [-broadcast] [-apply] [-cfg F] [-applied-cfg F] [-dump F] [-save-authkey F]\n"
	       "            [-every SEC] [-daemon] [-n N] [-model M] [-version V] [-hostname H]\n"
	       "subcommands: selftest | plan <cfg> | hostapd <cfg> <wlN> | collect <wlN.M...>\n");
}

int main(int argc, char **argv)
{
	setenv("PATH", "/sbin:/usr/sbin:/usr/bin:/bin", 1);

	if (argc > 1 && strcmp(argv[1], "selftest") == 0)
		return cmd_selftest();
	if (argc > 1 && strcmp(argv[1], "plan") == 0) {
		if (argc < 3) { fprintf(stderr, "usage: ax10 plan <cfg>\n"); return 1; }
		return cmd_plan(argv[2]);
	}
	if (argc > 1 && strcmp(argv[1], "hostapd") == 0) {
		if (argc < 4) { fprintf(stderr, "usage: ax10 hostapd <cfg> <wlN>\n"); return 1; }
		return cmd_hostapd(argv[2], argv[3]);
	}
	if (argc > 1 && strcmp(argv[1], "collect") == 0) {
		if (argc < 3) { fprintf(stderr, "usage: ax10 collect <wlN.M> [wlN.M ...]\n"); return 1; }
		return cmd_collect(argc - 2, argv + 2);
	}

	unifi_agent_opts o = {0};
	o.url = "http://127.0.0.1:8080/inform";
	o.mac_iface = "eth0";
	o.model = "U7LT";
	o.version = "6.8.2.15592";
	o.hostname = "ax10";
	o.every_sec = 10;
	o.adopt_port = 22;

	int daemon_mode = 0, every_set = 0;
#ifdef UNIFI_HAVE_SIM
	int sim = 0;
#endif
	const char *keyhex = NULL, *keyfile = NULL, *ipopt = NULL, *macopt = NULL;

	for (int i = 1; i < argc; i++) {
		char *a = argv[i];
		if      (strcmp(a, "--sim") == 0) {
#ifdef UNIFI_HAVE_SIM
			sim = 1;
#else
			fprintf(stderr, "--sim is not built into this (hardware) binary\n");
			return 1;
#endif
		}
		else if (strcmp(a, "-url") == 0)           o.url = argval(argc, argv, &i);
		else if (strcmp(a, "-key") == 0)           keyhex = argval(argc, argv, &i);
		else if (strcmp(a, "-key-file") == 0)      keyfile = argval(argc, argv, &i);
		else if (strcmp(a, "-mac-iface") == 0)     o.mac_iface = argval(argc, argv, &i);
		else if (strcmp(a, "-mac") == 0)           macopt = argval(argc, argv, &i);
		else if (strcmp(a, "-ip") == 0)            ipopt = argval(argc, argv, &i);
		else if (strcmp(a, "-model") == 0)         o.model = argval(argc, argv, &i);
		else if (strcmp(a, "-version") == 0)       o.version = argval(argc, argv, &i);
		else if (strcmp(a, "-hostname") == 0)      o.hostname = argval(argc, argv, &i);
		else if (strcmp(a, "-every") == 0)       { o.every_sec = atoi(argval(argc, argv, &i)); every_set = 1; }
		else if (strcmp(a, "-dump") == 0)          o.dump_cfg = argval(argc, argv, &i);
		else if (strcmp(a, "-save-authkey") == 0)  o.save_authkey = argval(argc, argv, &i);
		else if (strcmp(a, "-applied-cfg") == 0)   o.applied_cfg_seed = argval(argc, argv, &i);
		else if (strcmp(a, "-cfg") == 0)           o.bootstrap_cfg = argval(argc, argv, &i);
		else if (strcmp(a, "-broadcast") == 0)     o.broadcast = 1;
		else if (strcmp(a, "-apply") == 0)         o.apply = 1;
		else if (strcmp(a, "-daemon") == 0)        daemon_mode = 1;
		else if (strcmp(a, "-n") == 0)             o.iterations = atoi(argval(argc, argv, &i));
		else if (strcmp(a, "-h") == 0 || strcmp(a, "--help") == 0) { usage(); return 0; }
		else { fprintf(stderr, "unknown arg: %s\n", a); return 1; }
	}

#ifndef UNIFI_HAVE_SIM
	(void)every_set;   /* only read by the sim default-throttle logic */
#endif

	if (keyfile) {
		char *k = read_whole(keyfile);
		keyhex = k;   /* leaked at exit; fine for a one-shot */
	}
	o.authkey_hex = keyhex;
	if (ipopt)
		o.ip = inet_addr(ipopt);
	if (macopt) {
		unsigned b[6];
		if (sscanf(macopt, "%x:%x:%x:%x:%x:%x",
		           &b[0], &b[1], &b[2], &b[3], &b[4], &b[5]) != 6) {
			fprintf(stderr, "bad -mac %s (want AA:BB:CC:DD:EE:FF)\n", macopt);
			return 1;
		}
		for (int k = 0; k < 6; k++)
			o.mac[k] = (uint8_t)b[k];
	}

#ifdef UNIFI_HAVE_SIM
	/* A simulated run is finite and un-throttled by default, and dumps what it
	 * would have done. */
	if (sim) {
		if (o.iterations == 0)
			o.iterations = 3;
		if (!every_set)
			o.every_sec = 0;
	}
#endif

	if (daemon_mode) {
		pid_t pid = fork();
		if (pid < 0) { perror("fork"); return 1; }
		if (pid > 0) return 0;
		setsid();
	}

#ifdef UNIFI_HAVE_SIM
	unifi_platform *p = sim ? unifi_platform_sim_new(NULL)
	                        : unifi_platform_ax10_new();
#else
	unifi_platform *p = unifi_platform_ax10_new();
#endif
	if (!p) { fprintf(stderr, "platform create failed\n"); return 1; }

#ifdef UNIFI_HAVE_SIM
	if (sim)
		unifi_info("running against the SIMULATOR (no hardware)");
#endif

	unifi_agent *agent = unifi_agent_new(&o, p);
	if (!agent) {
		p->destroy(p);
		return 1;
	}
	unifi_agent_run(agent);

#ifdef UNIFI_HAVE_SIM
	if (sim) {
		int n = unifi_sim_command_count(p);
		printf("\n=== simulated commands (%d) ===\n", n);
		for (int i = 0; i < n; i++)
			printf("  %s\n", unifi_sim_command(p, i));
	}
#endif

	unifi_agent_free(agent);
	p->destroy(p);
	return 0;
}
