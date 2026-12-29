#include "unifi/client.h"
#include "unifi/inform.h"
#include "unifi/crypto.h"
#include "unifi/syscfg.h"
#include "unifi/plan.h"
#include "unifi/collect.h"
#include "unifi/sysinfo.h"
#include "unifi/json.h"
#include "unifi/buf.h"
#include "unifi/log.h"

#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <time.h>
#include <arpa/inet.h>

struct unifi_client {
	uint8_t  mac[6];
	char     macstr[18];
	char     serial[16];
	uint32_t ip;
	char     iface[16];         /* iface to re-read the live IP from, or "" */
	char    *hostname;
	char    *model;
	char    *version;
	char    *url;

	uint8_t  key[UNIFI_KEY_LEN];
	int      gcm;
	int      adopted;
	char     cfgversion[64];
	char     authkey_hex[40];   /* "" until adopted */
	char    *system_cfg;        /* last pushed system_cfg (owned), or NULL */

	/* CPU% is a delta between informs; remember the previous jiffies. */
	unsigned long long cpu_prev_total, cpu_prev_idle;

	/* Client-control state folded from replies (Tier 2). */
	char    *blocked_sta;       /* desired block list (newline MACs), owned */
	char     pending_cmd[24];   /* one-shot cmd name, "" if none */
	char     pending_mac[20];
	int      locating;
	int      pending_reboot;    /* controller asked for a reboot (one-shot) */
};

/* --- helpers --------------------------------------------------------------- */

static char *dupstr(const char *s, const char *dflt)
{
	s = (s && *s) ? s : dflt;
	char *r = malloc(strlen(s) + 1);
	if (!r)
		abort();
	strcpy(r, s);
	return r;
}

static void clean_hex(char *dst, size_t dstsz, const char *src)
{
	size_t j = 0;
	for (size_t i = 0; src && src[i] && j + 1 < dstsz; i++) {
		char ch = src[i];
		if ((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') ||
		    (ch >= 'A' && ch <= 'F'))
			dst[j++] = ch;
	}
	dst[j] = 0;
}

static void serial_of(const char *mac, char out[16])
{
	int j = 0;
	for (int i = 0; mac[i] && j < 15; i++)
		if (mac[i] != ':')
			out[j++] = (mac[i] >= 'a' && mac[i] <= 'z') ? (char)(mac[i] - 32) : mac[i];
	out[j] = 0;
}

/* Append a vap_table built from the last pushed system_cfg: one row per VAP in
 * the computed plan, each with its live sta_table (via iwinfo through the
 * platform). Returns the total associated-station count. */
struct dev_totals {
	int nsta;
	int nsta_2g, nsta_5g;   /* per-band, for radio_table_stats */
	unsigned long long tx_bytes, rx_bytes, tx_packets, rx_packets, tx_retries, tx_failed;
};

static void emit_vap_table(unifi_buf *b, const unifi_client *c,
                           unifi_platform *p, struct dev_totals *tot)
{
	memset(tot, 0, sizeof *tot);
	unifi_buf_puts(b, "\"vap_table\":[");
	if (c->system_cfg && p && p->run_capture) {
		unifi_cfg cfg;
		unifi_cfg_parse(c->system_cfg, &cfg);
		unifi_plan pl;
		unifi_plan_compute(&cfg, &pl);
		for (int i = 0; i < pl.nvap; i++) {
			const unifi_vap *v = &pl.vaps[i];
			unifi_radio_state rs;
			unifi_collect_radio(p, v->ifname, &rs);
			const char *radio = (v->band[0] == '5') ? "na" : "ng";
			const char *essid = rs.ssid[0] ? rs.ssid : v->ssid;
			int chan = rs.channel;

			unsigned long long vtxb = 0, vrxb = 0;
			for (int k = 0; k < rs.nsta; k++) {
				vtxb += rs.stations[k].tx_bytes;
				vrxb += rs.stations[k].rx_bytes;
			}

			if (i)
				unifi_buf_puts(b, ",");
			unifi_buf_printf(b,
				"{\"name\":\"%s\",\"essid\":\"%s\",\"bssid\":\"%s\",\"radio\":\"%s\","
				"\"channel\":%d,\"usage\":\"user\",\"state\":\"RUN\",\"up\":true,\"t\":\"vap\","
				"\"num_sta\":%d,\"user-num_sta\":%d,\"guest-num_sta\":0,"
				"\"rx_bytes\":%llu,\"tx_bytes\":%llu,\"sta_table\":[",
				v->ifname, essid, rs.bssid, radio, chan, rs.nsta, rs.nsta,
				vrxb, vtxb);
			for (int k = 0; k < rs.nsta; k++) {
				const unifi_station *st = &rs.stations[k];
				int rssi = st->signal - st->noise;
				if (k)
					unifi_buf_puts(b, ",");
				unifi_buf_printf(b,
					"{\"mac\":\"%s\",\"signal\":%d,\"noise\":%d,\"rssi\":%d,"
					"\"tx_rate\":%d,\"rx_rate\":%d,\"idletime\":%d,\"uptime\":%d,"
					"\"tx_bytes\":%llu,\"rx_bytes\":%llu,\"tx_packets\":%llu,"
					"\"rx_packets\":%llu,\"tx_retries\":%llu,\"tx_failed\":%llu,"
					"\"channel\":%d,\"radio\":\"%s\",\"essid\":\"%s\","
					"\"bssid\":\"%s\",\"ap_mac\":\"%s\"}",
					st->mac, st->signal, st->noise, rssi,
					(int)(st->tx_rate * 1000), (int)(st->rx_rate * 1000),
					st->inact_ms / 1000, st->conn_sec,
					st->tx_bytes, st->rx_bytes, st->tx_packets, st->rx_packets,
					st->tx_retries, st->tx_failed,
					chan, radio, essid, rs.bssid, c->macstr);

				tot->tx_bytes   += st->tx_bytes;
				tot->rx_bytes   += st->rx_bytes;
				tot->tx_packets += st->tx_packets;
				tot->rx_packets += st->rx_packets;
				tot->tx_retries += st->tx_retries;
				tot->tx_failed  += st->tx_failed;
			}
			unifi_buf_puts(b, "]}");
			tot->nsta += rs.nsta;
			if (radio[1] == 'a')        /* "na" = 5GHz, "ng" = 2.4GHz */
				tot->nsta_5g += rs.nsta;
			else
				tot->nsta_2g += rs.nsta;
			unifi_radio_state_free(&rs);
		}
		unifi_info("  vap_table: %d vaps / %d stations", pl.nvap, tot->nsta);
		unifi_cfg_free(&cfg);
	}
	unifi_buf_puts(b, "]");
}

/* "system-stats" (the dashboard CPU/MEM gauges; values are strings) and
 * "sys_stats" (load average as strings, memory as absolute bytes). */
static void emit_system_stats(unifi_buf *b, unifi_client *c, unifi_platform *p,
                              uint32_t uptime)
{
	unifi_sysinfo si;
	unifi_collect_sysinfo(p, &si, &c->cpu_prev_total, &c->cpu_prev_idle);
	unifi_buf_printf(b,
		"\"system-stats\":{\"cpu\":\"%.1f\",\"mem\":\"%.1f\",\"uptime\":\"%u\"},",
		si.cpu_pct, si.mem_pct, uptime);
	unifi_buf_printf(b,
		"\"sys_stats\":{\"loadavg_1\":\"%s\",\"loadavg_5\":\"%s\",\"loadavg_15\":\"%s\","
		"\"mem_used\":%llu,\"mem_total\":%llu,\"mem_buffer\":%llu},",
		si.load1[0] ? si.load1 : "0.00", si.load5[0] ? si.load5 : "0.00",
		si.load15[0] ? si.load15 : "0.00", si.mem_used, si.mem_total, si.mem_buffer);
}

/* The wired uplink with live byte/packet counters from /proc/net/dev. */
static void emit_if_table(unifi_buf *b, const unifi_client *c, unifi_platform *p,
                          const char *ipstr)
{
	unsigned long long rxb = 0, rxp = 0, txb = 0, txp = 0;
	if (p && p->read_file) {
		char *nd = p->read_file(p, "/proc/net/dev", NULL);
		if (nd) {
			unifi_sysinfo_parse_netdev(nd, "eth0", &rxb, &rxp, &txb, &txp);
			free(nd);
		}
	}
	unifi_buf_printf(b,
		"\"if_table\":[{\"name\":\"eth0\",\"mac\":\"%s\",\"ip\":\"%s\",\"up\":true,"
		"\"enable\":true,\"full_duplex\":true,\"rx_bytes\":%llu,\"rx_packets\":%llu,"
		"\"tx_bytes\":%llu,\"tx_packets\":%llu}],",
		c->macstr, ipstr, rxb, rxp, txb, txp);
}

/* Live radio_table (with an athstats airtime sub-object) plus the sibling
 * radio_table_stats array -- two parser lineages the controller may use, so we
 * populate both. wl1 -> wifi0/ng (2.4GHz), wl0 -> wifi1/na (5GHz). */
static void emit_radio_tables(unifi_buf *b, unifi_platform *p,
                              const struct dev_totals *tot)
{
	const struct { const char *wl, *name, *radio; int max_tx, nsta; } R[2] = {
		{ "wl1", "wifi0", "ng", 22, tot->nsta_2g },
		{ "wl0", "wifi1", "na", 23, tot->nsta_5g },
	};
	unifi_radio_stats rs[2];
	for (int i = 0; i < 2; i++)
		unifi_collect_radio_stats(p, R[i].wl, &rs[i]);

	unifi_buf_puts(b, "\"radio_table\":[");
	for (int i = 0; i < 2; i++) {
		const unifi_radio_stats *s = &rs[i];
		unifi_buf_printf(b, "%s"
			"{\"name\":\"%s\",\"radio\":\"%s\",\"channel\":%d,\"ht\":\"%d\","
			"\"min_txpower\":5,\"max_txpower\":%d,\"nss\":2,\"tx_power\":%d,"
			"\"tx_power_mode\":\"auto\",\"antenna_gain\":3,\"builtin_antenna\":true,"
			"\"builtin_ant_gain\":3,\"athstats\":{\"cu_total\":%d,\"cu_self_rx\":%d,"
			"\"cu_self_tx\":%d,\"cu_interf\":%d}}",
			i ? "," : "", R[i].name, R[i].radio, s->channel, s->width ? s->width : 20,
			R[i].max_tx, s->tx_power ? s->tx_power : R[i].max_tx,
			s->cu_total, s->cu_self_rx, s->cu_self_tx, s->cu_interf);
	}
	unifi_buf_puts(b, "],");

	unifi_buf_puts(b, "\"radio_table_stats\":[");
	for (int i = 0; i < 2; i++) {
		const unifi_radio_stats *s = &rs[i];
		int sat = 100 - s->cu_total;      /* busier channel -> lower experience */
		if (sat < 0)
			sat = 0;
		unifi_buf_printf(b, "%s"
			"{\"name\":\"%s\",\"radio\":\"%s\",\"channel\":%d,\"state\":\"RUN\","
			"\"cu_total\":%d,\"cu_self_rx\":%d,\"cu_self_tx\":%d,\"cu_interf\":%d,"
			"\"satisfaction\":%d,\"num_sta\":%d,\"user-num_sta\":%d,\"guest-num_sta\":0,"
			"\"tx_power\":%d,\"extchannel\":0,\"gain\":3}",
			i ? "," : "", R[i].name, R[i].radio, s->channel, s->cu_total,
			s->cu_self_rx, s->cu_self_tx, s->cu_interf, sat, R[i].nsta, R[i].nsta,
			s->tx_power ? s->tx_power : R[i].max_tx);
	}
	unifi_buf_puts(b, "],");
}

static char *build_payload(unifi_client *c, unifi_platform *p, uint32_t uptime)
{
	/* Re-resolve our own IP live each inform. At boot the stock firmware
	 * briefly leaves its default 192.168.0.254 on the LAN bridge before the
	 * DHCP lease lands; resolving once at startup would freeze that stale
	 * value. Keep the last-good IP if the lookup fails or returns nothing. */
	if (p->get_ipv4 && c->iface[0]) {
		uint32_t cur = p->get_ipv4(p, c->iface);
		if (cur)
			c->ip = cur;
	}

	char ipstr[16];
	struct in_addr ia;
	ia.s_addr = c->ip;
	snprintf(ipstr, sizeof ipstr, "%s", inet_ntoa(ia));

	int def = c->adopted ? 0 : 1;
	int state = c->adopted ? 2 : 1;

	/* vap_table is the costly pass (iwinfo + wl per VAP and station) and it
	 * yields the per-radio station counts radio_table_stats reports, so build
	 * it once into a temp buffer and splice it in below. */
	unifi_buf vb;
	unifi_buf_init(&vb);
	struct dev_totals tot;
	emit_vap_table(&vb, c, p, &tot);

	unifi_buf b;
	unifi_buf_init(&b);
	unifi_buf_printf(&b,
		"{\"mac\":\"%s\",\"serial\":\"%s\",\"model\":\"%s\",\"model_display\":\"%s\","
		"\"display_name\":\"%s\",\"type\":\"uap\",\"version\":\"%s\",\"board_rev\":0,"
		"\"ip\":\"%s\",\"hostname\":\"%s\",\"inform_url\":\"%s\",\"uptime\":%u,\"time\":%ld,"
		"\"cfgversion\":\"%s\",\"fw_caps\":3,\"state\":%d,\"default\":%s,\"_default_key\":%s,"
		"\"uplink\":\"eth0\",\"has_eth1\":false,",
		c->macstr, c->serial, c->model, c->model, c->model, c->version, ipstr,
		c->hostname, c->url, uptime, (long)time(NULL), c->cfgversion, state,
		def ? "true" : "false", def ? "true" : "false");
	emit_if_table(&b, c, p, ipstr);
	emit_system_stats(&b, c, p, uptime);
	emit_radio_tables(&b, p, &tot);
	unifi_buf_append(&b, vb.data, vb.len);   /* "vap_table":[...] */
	unifi_buf_free(&vb);
	unifi_buf_printf(&b,
		",\"num_sta\":%d,\"user-num_sta\":%d,\"guest-num_sta\":0,"
		"\"stat\":{\"user-num_sta\":%d,\"tx_packets\":%llu,\"tx_bytes\":%llu,"
		"\"tx_retries\":%llu,\"tx_failed\":%llu,\"rx_packets\":%llu,\"rx_bytes\":%llu},"
		"\"selfrun_beacon\":true,\"isolated\":false,\"locating\":%s}",
		tot.nsta, tot.nsta, tot.nsta,
		tot.tx_packets, tot.tx_bytes, tot.tx_retries, tot.tx_failed,
		tot.rx_packets, tot.rx_bytes, c->locating ? "true" : "false");
	return unifi_buf_steal(&b);
}

static void handle_reply(unifi_client *c, const char *json)
{
	char *typ = unifi_json_string(json, "_type");
	unifi_info("  reply _type=%s", typ ? typ : "?");

	char *topcv = unifi_json_string(json, "cfgversion");
	if (topcv && *topcv)
		snprintf(c->cfgversion, sizeof c->cfgversion, "%s", topcv);
	free(topcv);

	char *mgmt = unifi_json_string(json, "mgmt_cfg");
	if (mgmt) {
		unifi_cfg mc;
		unifi_cfg_parse(mgmt, &mc);
		const char *cv = unifi_cfg_get(&mc, "cfgversion");
		if (cv && *cv && strcmp(cv, c->cfgversion) != 0) {
			snprintf(c->cfgversion, sizeof c->cfgversion, "%s", cv);
			unifi_info("  cfgversion -> %s", cv);
		}
		const char *ak = unifi_cfg_get(&mc, "authkey");
		if (ak && *ak) {
			uint8_t nk[UNIFI_KEY_LEN];
			if (unifi_key_from_hex(ak, nk) == 0) {
				if (memcmp(nk, c->key, UNIFI_KEY_LEN) != 0) {
					memcpy(c->key, nk, UNIFI_KEY_LEN);
					unifi_info("  ADOPTED: switched to controller authkey");
				}
				c->adopted = 1;
				clean_hex(c->authkey_hex, sizeof c->authkey_hex, ak);
			}
		}
		const char *gc = unifi_cfg_get(&mc, "use_aes_gcm");
		if (gc && strcmp(gc, "true") == 0 && !c->gcm) {
			c->gcm = 1;
			unifi_info("  switched to AES-GCM");
		}
		unifi_cfg_free(&mc);
		free(mgmt);
	}

	char *sys = unifi_json_string(json, "system_cfg");
	if (sys && *sys) {
		free(c->system_cfg);
		c->system_cfg = sys;   /* take ownership */
	} else {
		free(sys);
	}

	/* Persistent block list (newline-separated MACs). Present on setparam; when
	 * absent (e.g. a bare noop) keep the last one. */
	char *bs = unifi_json_string(json, "blocked_sta");
	if (bs) {
		free(c->blocked_sta);
		c->blocked_sta = bs;   /* may be "" meaning "no blocks" */
	}

	/* One-shot device commands. Locate is pure state echoed back in the inform;
	 * block/kick need the radios so they are left for the agent to actuate. The
	 * remote-exec / SSH-tunnel family is refused outright. */
	if (typ && (strcmp(typ, "reboot") == 0 || strcmp(typ, "power-cycle") == 0)) {
		/* The controller asks for a reboot as its own reply type (confirmed live),
		 * not as a cmd under _type:"cmd". */
		c->pending_reboot = 1;
	} else if (typ && strcmp(typ, "cmd") == 0) {
		char *cmd = unifi_json_string(json, "cmd");
		char *mac = unifi_json_string(json, "mac");
		if (cmd) {
			if (strcmp(cmd, "set-locate") == 0) {
				c->locating = 1;
			} else if (strcmp(cmd, "unset-locate") == 0) {
				c->locating = 0;
			} else if (strcmp(cmd, "kick-sta") == 0 ||
			           strcmp(cmd, "block-sta") == 0 ||
			           strcmp(cmd, "unblock-sta") == 0) {
				snprintf(c->pending_cmd, sizeof c->pending_cmd, "%s", cmd);
				snprintf(c->pending_mac, sizeof c->pending_mac, "%s", mac ? mac : "");
			} else if (strcmp(cmd, "reboot") == 0 || strcmp(cmd, "power-cycle") == 0) {
				c->pending_reboot = 1;
			} else {
				unifi_info("  refusing cmd '%s'", cmd);
			}
		}
		free(cmd);
		free(mac);
	}
	free(typ);
}

/* --- lifecycle ------------------------------------------------------------- */

unifi_client *unifi_client_new(const unifi_client_opts *o)
{
	unifi_client *c = calloc(1, sizeof *c);
	if (!c)
		return NULL;
	memcpy(c->mac, o->mac, 6);
	snprintf(c->macstr, sizeof c->macstr, "%02x:%02x:%02x:%02x:%02x:%02x",
	         o->mac[0], o->mac[1], o->mac[2], o->mac[3], o->mac[4], o->mac[5]);
	serial_of(c->macstr, c->serial);
	c->ip = o->ip;
	snprintf(c->iface, sizeof c->iface, "%s", o->mac_iface ? o->mac_iface : "");
	c->hostname = dupstr(o->hostname, "ax10");
	c->model = dupstr(o->model, "U7LT");
	c->version = dupstr(o->version, "6.8.2.15592");
	c->url = dupstr(o->url, "http://127.0.0.1:8080/inform");
	snprintf(c->cfgversion, sizeof c->cfgversion, "0");

	char hex[40];
	clean_hex(hex, sizeof hex, o->authkey_hex);
	if (*hex && unifi_key_from_hex(hex, c->key) == 0) {
		/* A stored key means already adopted; this controller speaks GCM. */
		c->adopted = 1;
		c->gcm = 1;
		snprintf(c->authkey_hex, sizeof c->authkey_hex, "%s", hex);
	} else {
		unifi_default_key(c->key);
	}
	return c;
}

void unifi_client_free(unifi_client *c)
{
	if (!c)
		return;
	free(c->hostname);
	free(c->model);
	free(c->version);
	free(c->url);
	free(c->system_cfg);
	free(c->blocked_sta);
	free(c);
}

/* --- inform ---------------------------------------------------------------- */

int unifi_client_inform(unifi_client *c, unifi_platform *p, uint32_t uptime)
{
	if (!p || !p->http_post)
		return -1;

	char *payload = build_payload(c, p, uptime);
	uint8_t *frame = NULL;
	long fl = unifi_inform_encode(c->mac, (const uint8_t *)payload, strlen(payload),
	                              c->key, c->gcm, &frame);
	free(payload);
	if (fl < 0)
		return -1;

	int status = -1;
	uint8_t *resp = NULL;
	size_t rlen = 0;
	int rc = p->http_post(p, c->url, frame, (size_t)fl, &status, &resp, &rlen);
	free(frame);
	if (rc != 0) {
		free(resp);
		return -1;
	}

	if (status == 200 && rlen >= UNIFI_INFORM_HDR_LEN) {
		uint8_t *pt = NULL;
		long pl = unifi_inform_decode(resp, rlen, c->key, &pt);
		if (pl >= 0) {
			char *js = malloc((size_t)pl + 1);
			if (js) {
				memcpy(js, pt, (size_t)pl);
				js[pl] = 0;
				handle_reply(c, js);
				free(js);
			}
			free(pt);
		} else {
			unifi_warn("  inform 200 but decode failed");
		}
	}
	free(resp);
	return status;
}

/* --- accessors ------------------------------------------------------------- */

const char *unifi_client_system_cfg(const unifi_client *c) { return c->system_cfg; }
int         unifi_client_adopted(const unifi_client *c)    { return c->adopted; }
int         unifi_client_gcm(const unifi_client *c)        { return c->gcm; }
const char *unifi_client_authkey_hex(const unifi_client *c)
{
	return c->authkey_hex[0] ? c->authkey_hex : NULL;
}

void unifi_client_set_system_cfg(unifi_client *c, const char *cfg)
{
	if (!c || !cfg || !*cfg)
		return;
	char *dup = malloc(strlen(cfg) + 1);
	if (!dup)
		return;
	strcpy(dup, cfg);
	free(c->system_cfg);
	c->system_cfg = dup;
}

const char *unifi_client_blocked_sta(const unifi_client *c)
{
	return (c->blocked_sta && c->blocked_sta[0]) ? c->blocked_sta : NULL;
}

int unifi_client_locating(const unifi_client *c) { return c->locating; }

int unifi_client_take_command(unifi_client *c, char *cmd, size_t cmdsz,
                              char *mac, size_t macsz)
{
	if (!c->pending_cmd[0])
		return 0;
	snprintf(cmd, cmdsz, "%s", c->pending_cmd);
	snprintf(mac, macsz, "%s", c->pending_mac);
	c->pending_cmd[0] = 0;
	c->pending_mac[0] = 0;
	return 1;
}

int unifi_client_take_reboot(unifi_client *c)
{
	int r = c->pending_reboot;
	c->pending_reboot = 0;
	return r;
}
