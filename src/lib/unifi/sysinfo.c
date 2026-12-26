#define _GNU_SOURCE
#include "unifi/sysinfo.h"

#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <ctype.h>

/* --- system health --------------------------------------------------------- */

static unsigned long long kb_after(const char *text, const char *label)
{
	const char *p = text ? strstr(text, label) : NULL;
	if (!p)
		return 0;
	unsigned long long v = 0;
	sscanf(p + strlen(label), "%llu", &v);   /* "%llu" skips leading spaces */
	return v;
}

void unifi_sysinfo_parse_meminfo(const char *text, unifi_sysinfo *si)
{
	unsigned long long total = kb_after(text, "MemTotal:");
	unsigned long long avail = kb_after(text, "MemAvailable:");
	unsigned long long buf   = kb_after(text, "Buffers:");
	si->mem_total  = total * 1024ULL;
	si->mem_buffer = buf * 1024ULL;
	if (total) {
		unsigned long long used = total > avail ? total - avail : 0;
		si->mem_used = used * 1024ULL;
		si->mem_pct  = (double)used * 100.0 / (double)total;
	}
}

void unifi_sysinfo_parse_loadavg(const char *text, unifi_sysinfo *si)
{
	si->load1[0] = si->load5[0] = si->load15[0] = 0;
	if (!text)
		return;
	char a[8] = "", b[8] = "", c[8] = "";
	sscanf(text, "%7s %7s %7s", a, b, c);
	snprintf(si->load1, sizeof si->load1, "%s", a);
	snprintf(si->load5, sizeof si->load5, "%s", b);
	snprintf(si->load15, sizeof si->load15, "%s", c);
}

int unifi_sysinfo_parse_netdev(const char *text, const char *iface,
                               unsigned long long *rx_bytes,
                               unsigned long long *rx_packets,
                               unsigned long long *tx_bytes,
                               unsigned long long *tx_packets)
{
	if (!text || !iface)
		return -1;
	char needle[32];
	snprintf(needle, sizeof needle, "%s:", iface);
	const char *p = strstr(text, needle);
	if (!p)
		return -1;
	p += strlen(needle);
	/* rx: bytes packets errs drop fifo frame compressed multicast
	 * tx: bytes packets ... -> fields 0 and 1 are rx, fields 8 and 9 are tx. */
	unsigned long long v[16] = {0};
	int n = 0;
	while (n < 16) {
		while (*p == ' ' || *p == '\t')
			p++;
		if (!isdigit((unsigned char)*p))
			break;
		v[n++] = strtoull(p, (char **)&p, 10);
	}
	if (n < 10)
		return -1;
	if (rx_bytes)   *rx_bytes = v[0];
	if (rx_packets) *rx_packets = v[1];
	if (tx_bytes)   *tx_bytes = v[8];
	if (tx_packets) *tx_packets = v[9];
	return 0;
}

int unifi_sysinfo_parse_stat(const char *text, unsigned long long *total,
                             unsigned long long *idle)
{
	const char *p = text ? strstr(text, "cpu ") : NULL;
	if (!p)
		return -1;
	p += 4;
	unsigned long long v[10] = {0};
	int n = 0;
	while (n < 10) {
		while (*p == ' ')
			p++;
		if (!isdigit((unsigned char)*p))
			break;
		v[n++] = strtoull(p, (char **)&p, 10);
	}
	/* user nice system idle iowait irq softirq steal guest guest_nice */
	unsigned long long t = 0;
	for (int i = 0; i < n; i++)
		t += v[i];
	*total = t;
	*idle = (n > 3 ? v[3] : 0) + (n > 4 ? v[4] : 0);   /* idle + iowait */
	return 0;
}

void unifi_collect_sysinfo(unifi_platform *p, unifi_sysinfo *si,
                           unsigned long long *prev_total,
                           unsigned long long *prev_idle)
{
	memset(si, 0, sizeof *si);
	if (!p || !p->read_file)
		return;

	char *mi = p->read_file(p, "/proc/meminfo", NULL);
	if (mi) {
		unifi_sysinfo_parse_meminfo(mi, si);
		free(mi);
	}
	char *la = p->read_file(p, "/proc/loadavg", NULL);
	if (la) {
		unifi_sysinfo_parse_loadavg(la, si);
		free(la);
	}
	char *stat = p->read_file(p, "/proc/stat", NULL);
	if (stat) {
		unsigned long long total = 0, idle = 0;
		if (unifi_sysinfo_parse_stat(stat, &total, &idle) == 0) {
			unsigned long long dt = total - *prev_total;
			unsigned long long di = idle - *prev_idle;
			if (*prev_total && dt)        /* delta since the last inform */
				si->cpu_pct = (double)(dt - di) * 100.0 / (double)dt;
			else if (total)               /* first sample: average since boot */
				si->cpu_pct = (double)(total - idle) * 100.0 / (double)total;
			*prev_total = total;
			*prev_idle = idle;
		}
		free(stat);
	}
	if (si->cpu_pct < 0)
		si->cpu_pct = 0;
	if (si->cpu_pct > 100)
		si->cpu_pct = 100;
}

/* --- per-radio RF state ---------------------------------------------------- */

void unifi_radio_stats_parse_chanspec(const char *text, unifi_radio_stats *r)
{
	if (!text)
		return;
	/* "36/80 (0xe02a)"  "5u (0x1903)"  "6 (0x1006)" */
	int ch = 0;
	if (sscanf(text, "%d", &ch) == 1 && ch > 0) {
		r->channel = ch;
		r->valid = 1;
		const char *slash = strchr(text, '/');
		if (slash) {
			r->width = atoi(slash + 1);
		} else {
			/* a 'u'/'l' sideband marker before the space means 40 MHz */
			int w = 20;
			for (const char *q = text; *q && *q != ' '; q++)
				if (*q == 'u' || *q == 'l')
					w = 40;
			r->width = w;
		}
	}
}

void unifi_radio_stats_parse_chanim(const char *text, unifi_radio_stats *r)
{
	if (!text)
		return;
	/* Skip the "version:" and column-header lines; parse the first data row.
	 * cols: chanspec tx inbss obss nocat nopkt doze txop goodtx badtx glitch
	 *       badplcp knoise idle timestamp */
	const char *ln = strstr(text, "knoise");       /* end of the header line */
	if (ln) {
		ln = strchr(ln, '\n');
		if (ln)
			ln++;
	}
	if (!ln)
		ln = text;
	unsigned cs;
	int tx, inbss, obss, nocat, nopkt, doze, txop, goodtx, badtx, glitch, badplcp, knoise, idle;
	int got = sscanf(ln, "%x %d %d %d %d %d %d %d %d %d %d %d %d %d",
	                 &cs, &tx, &inbss, &obss, &nocat, &nopkt, &doze, &txop,
	                 &goodtx, &badtx, &glitch, &badplcp, &knoise, &idle);
	if (got >= 14) {
		int cu = 100 - idle;
		r->cu_total   = cu < 0 ? 0 : (cu > 100 ? 100 : cu);
		r->cu_self_tx = tx;
		r->cu_self_rx = inbss;
		r->cu_interf  = obss + nocat + nopkt;
		r->noise      = knoise;
		r->valid = 1;
	}
}

void unifi_radio_stats_parse_txpwr(const char *text, unifi_radio_stats *r)
{
	if (!text)
		return;
	/* "TxPower is 127 qdbm, 31.75 dbm, 1496 mW  Override is Off" */
	const char *p = strstr(text, "qdbm,");
	double dbm = 0;
	if (p && sscanf(p + 5, "%lf", &dbm) == 1) {
		r->tx_power = (int)(dbm + 0.5);
		r->valid = 1;
	}
}

void unifi_radio_stats_parse_temp(const char *text, unifi_radio_stats *r)
{
	if (!text)
		return;
	int t = 0;
	if (sscanf(text, "%d", &t) == 1 && t > 0 && t < 200) {
		r->temp_c = t;
		r->valid = 1;
	}
}

int unifi_collect_radio_stats(unifi_platform *p, const char *radio,
                              unifi_radio_stats *r)
{
	memset(r, 0, sizeof *r);
	snprintf(r->radio, sizeof r->radio, "%s", radio);
	if (!p || !p->run_capture)
		return -1;

	static const struct { const char *sub; void (*fn)(const char *, unifi_radio_stats *); }
	probes[] = {
		{ "chanspec",      unifi_radio_stats_parse_chanspec },
		{ "chanim_stats",  unifi_radio_stats_parse_chanim },
		{ "txpwr1",        unifi_radio_stats_parse_txpwr },
		{ "phy_tempsense", unifi_radio_stats_parse_temp },
	};
	for (unsigned i = 0; i < sizeof probes / sizeof probes[0]; i++) {
		char cmd[128];
		snprintf(cmd, sizeof cmd,
		         "PATH=/sbin:/usr/sbin:/usr/bin:/bin wl -i %s %s 2>/dev/null",
		         radio, probes[i].sub);
		char *out = p->run_capture(p, cmd);
		if (out) {
			probes[i].fn(out, r);
			free(out);
		}
	}
	char cmd[128];
	snprintf(cmd, sizeof cmd,
	         "PATH=/sbin:/usr/sbin:/usr/bin:/bin wl -i %s he enab 2>/dev/null", radio);
	char *he = p->run_capture(p, cmd);
	if (he) {
		r->he = (atoi(he) == 1);
		free(he);
	}
	return 0;
}
