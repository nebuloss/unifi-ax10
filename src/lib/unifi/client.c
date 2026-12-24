#include "unifi/client.h"
#include "unifi/inform.h"
#include "unifi/crypto.h"
#include "unifi/syscfg.h"
#include "unifi/plan.h"
#include "unifi/collect.h"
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
			unifi_radio_state_free(&rs);
		}
		unifi_info("  vap_table: %d vaps / %d stations", pl.nvap, tot->nsta);
		unifi_cfg_free(&cfg);
	}
	unifi_buf_puts(b, "]");
}

static char *build_payload(const unifi_client *c, unifi_platform *p, uint32_t uptime)
{
	char ipstr[16];
	struct in_addr ia;
	ia.s_addr = c->ip;
	snprintf(ipstr, sizeof ipstr, "%s", inet_ntoa(ia));

	int def = c->adopted ? 0 : 1;
	int state = c->adopted ? 2 : 1;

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
	unifi_buf_printf(&b,
		"\"if_table\":[{\"name\":\"eth0\",\"mac\":\"%s\",\"ip\":\"%s\",\"up\":true}],",
		c->macstr, ipstr);
	unifi_buf_puts(&b,
		"\"radio_table\":[{\"name\":\"wifi0\",\"radio\":\"ng\",\"channel\":\"auto\",\"ht\":\"20\","
		"\"min_txpower\":5,\"max_txpower\":22,\"nss\":2,\"tx_power\":\"auto\",\"tx_power_mode\":\"auto\","
		"\"antenna_gain\":3,\"builtin_antenna\":true,\"builtin_ant_gain\":3},"
		"{\"name\":\"wifi1\",\"radio\":\"na\",\"channel\":\"auto\",\"ht\":\"80\",\"min_txpower\":5,"
		"\"max_txpower\":23,\"nss\":2,\"tx_power\":\"auto\",\"tx_power_mode\":\"auto\",\"antenna_gain\":3,"
		"\"builtin_antenna\":true,\"builtin_ant_gain\":3}],");
	struct dev_totals tot;
	emit_vap_table(&b, c, p, &tot);
	unifi_buf_printf(&b,
		",\"num_sta\":%d,\"user-num_sta\":%d,\"guest-num_sta\":0,"
		"\"stat\":{\"user-num_sta\":%d,\"tx_packets\":%llu,\"tx_bytes\":%llu,"
		"\"tx_retries\":%llu,\"tx_failed\":%llu,\"rx_packets\":%llu,\"rx_bytes\":%llu},"
		"\"selfrun_beacon\":true,\"isolated\":false,\"locating\":false}",
		tot.nsta, tot.nsta, tot.nsta,
		tot.tx_packets, tot.tx_bytes, tot.tx_retries, tot.tx_failed,
		tot.rx_packets, tot.rx_bytes);
	return unifi_buf_steal(&b);
}

static void handle_reply(unifi_client *c, const char *json)
{
	char *typ = unifi_json_string(json, "_type");
	unifi_info("  reply _type=%s", typ ? typ : "?");
	free(typ);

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
