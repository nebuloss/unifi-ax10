/* unifi/sysinfo.h - device + radio health for the inform (Tier 1 telemetry).
 *
 * Two families of pure parsers (testable off device) plus collectors that drive
 * them through the platform HAL:
 *   - system health from /proc (cpu %, memory %, load average) -> the inform's
 *     "system-stats" (strings) and "sys_stats" objects the controller's device
 *     page reads.
 *   - per-radio RF state from the Broadcom "wl" tool (channel/width/tx-power,
 *     channel utilization + noise from chanim_stats, PHY temperature) -> the
 *     inform's live radio_table / radio_table_stats / athstats. */
#pragma once

#include "platform.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
	double cpu_pct;          /* 0..100, over the last sample interval */
	double mem_pct;          /* 0..100 (used / total) */
	unsigned long long mem_used, mem_total, mem_buffer;  /* bytes */
	char   load1[8], load5[8], load15[8];                /* as reported */
} unifi_sysinfo;

/* Parse /proc/meminfo -> mem_pct/mem_used/mem_total/mem_buffer (uses MemTotal
 * and MemAvailable; Buffers -> mem_buffer). */
void unifi_sysinfo_parse_meminfo(const char *text, unifi_sysinfo *si);

/* Parse /proc/loadavg -> load1/load5/load15 (verbatim first three tokens). */
void unifi_sysinfo_parse_loadavg(const char *text, unifi_sysinfo *si);

/* Parse /proc/net/dev for one interface's cumulative byte/packet counters.
 * Returns 0 if the interface line was found, -1 otherwise. */
int  unifi_sysinfo_parse_netdev(const char *text, const char *iface,
                                unsigned long long *rx_bytes,
                                unsigned long long *rx_packets,
                                unsigned long long *tx_bytes,
                                unsigned long long *tx_packets);

/* Parse the "cpu " line of /proc/stat into total and idle jiffies (idle counts
 * idle+iowait). Returns 0 on success, -1 if the line is absent. */
int  unifi_sysinfo_parse_stat(const char *text, unsigned long long *total,
                              unsigned long long *idle);

/* Collect system health through the platform. cpu % is a delta: pass the
 * previous total/idle jiffies (0/0 the first time -> average since boot) and
 * they are updated in place for the next call. */
void unifi_collect_sysinfo(unifi_platform *p, unifi_sysinfo *si,
                           unsigned long long *prev_total,
                           unsigned long long *prev_idle);

typedef struct {
	char radio[8];           /* "wl0" / "wl1" */
	int  channel;
	int  width;              /* MHz: 20 / 40 / 80 / 160 */
	int  tx_power;           /* dBm */
	int  temp_c;             /* PHY temperature, Celsius */
	int  noise;              /* dBm (chanim knoise) */
	int  cu_total;           /* % channel utilization (100 - idle) */
	int  cu_self_tx;         /* % our tx airtime */
	int  cu_self_rx;         /* % our in-BSS rx airtime */
	int  cu_interf;          /* % other-BSS + uncategorized + non-wifi */
	int  he;                 /* 1 if 802.11ax capable */
	int  valid;              /* 1 once any field parsed */
} unifi_radio_stats;

void unifi_radio_stats_parse_chanspec(const char *text, unifi_radio_stats *r);
void unifi_radio_stats_parse_chanim(const char *text, unifi_radio_stats *r);
void unifi_radio_stats_parse_txpwr(const char *text, unifi_radio_stats *r);
void unifi_radio_stats_parse_temp(const char *text, unifi_radio_stats *r);

/* Collect one radio's live RF state (wl chanspec / chanim_stats / txpwr1 /
 * phy_tempsense / he enab) through the platform. Returns 0, or -1 if the
 * platform cannot capture output. Absent fields stay 0. */
int  unifi_collect_radio_stats(unifi_platform *p, const char *radio,
                               unifi_radio_stats *r);

#ifdef __cplusplus
}
#endif
