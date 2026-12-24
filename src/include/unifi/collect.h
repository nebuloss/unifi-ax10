/* unifi/collect.h - read live Wi-Fi state (per-VAP + associated stations).
 *
 * Parses `iwinfo <ifname> info` and `iwinfo <ifname> assoclist` (the AX10's
 * Broadcom "wl" backend) into structs for the inform vap_table / sta_table, so
 * the controller shows connected clients. The parsers are pure (testable off
 * device); unifi_collect_radio drives them through the platform HAL. */
#pragma once

#include <stddef.h>
#include "platform.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
	char   mac[18];
	int    signal;     /* dBm */
	int    noise;      /* dBm */
	int    inact_ms;   /* ms since last activity */
	double rx_rate;    /* Mbit/s */
	double tx_rate;    /* Mbit/s */
	/* Cumulative counters from `wl sta_info` (0 until that is parsed). */
	unsigned long long tx_bytes, rx_bytes;
	unsigned long long tx_packets, rx_packets;
	unsigned long long tx_retries;  /* retransmitted frames */
	unsigned long long tx_failed;   /* failures + retry-exhausted */
	int    conn_sec;   /* "in network" seconds = per-station uptime */
} unifi_station;

typedef struct {
	char   ifname[16];
	char   ssid[64];
	char   bssid[18];
	char   mode[16];
	int    channel;
	int    freq_mhz;
	int    tx_power;         /* dBm */
	char   encryption[32];
	char   driver[16];       /* iwinfo "Type" (wl = Broadcom) */
	unifi_station *stations; /* malloc'd, owned */
	int    nsta;
} unifi_radio_state;

/* Parse `iwinfo <ifname> info` into *r (stations left empty). */
void unifi_collect_parse_info(const char *ifname, const char *out, unifi_radio_state *r);

/* Parse `iwinfo <ifname> assoclist`; returns the station count and sets
 * *stations to a malloc'd array (caller frees), or 0 / NULL if none. */
int  unifi_collect_parse_assoclist(const char *out, unifi_station **stations);

/* Augment *st with the cumulative counters from `wl -i <if> sta_info <mac>`
 * (tx/rx bytes+packets, tx_retries, tx_failed, conn_sec). Leaves the fields it
 * cannot find at 0. iwinfo gives no retry data; this is the Broadcom source. */
void unifi_collect_parse_sta_info(const char *out, unifi_station *st);

/* Collect one VAP's live state through the platform (iwinfo info + assoclist).
 * A non-existent interface yields nsta=0 and empty fields. Returns 0, or -1 if
 * the platform cannot capture command output. */
int  unifi_collect_radio(unifi_platform *p, const char *ifname, unifi_radio_state *r);

/* Free the station list held by r (not r itself). */
void unifi_radio_state_free(unifi_radio_state *r);

#ifdef __cplusplus
}
#endif
