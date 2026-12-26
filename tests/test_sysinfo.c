/* Tier 1: the /proc + wl parsers that feed the inform's system-stats/sys_stats
 * and live radio_table. Inputs are verbatim captures from the AX10. */
#include "unifi/sysinfo.h"
#include "test_util.h"

#include <string.h>

int main(void)
{
	/* --- /proc/meminfo (real AX10 capture) --- */
	unifi_sysinfo si;
	memset(&si, 0, sizeof si);
	unifi_sysinfo_parse_meminfo(
		"MemTotal:         253672 kB\n"
		"MemFree:           84512 kB\n"
		"MemAvailable:      96784 kB\n"
		"Buffers:           10808 kB\n"
		"Cached:            36288 kB\n", &si);
	CHECK(si.mem_total  == 253672ULL * 1024);
	CHECK(si.mem_used   == (253672ULL - 96784ULL) * 1024);
	CHECK(si.mem_buffer == 10808ULL * 1024);
	CHECK(si.mem_pct > 61.0 && si.mem_pct < 62.0);     /* 156888/253672 ~ 61.8% */

	/* --- /proc/loadavg --- */
	memset(&si, 0, sizeof si);
	unifi_sysinfo_parse_loadavg("0.67 0.39 0.34 1/105 30005\n", &si);
	CHECK(strcmp(si.load1, "0.67") == 0);
	CHECK(strcmp(si.load5, "0.39") == 0);
	CHECK(strcmp(si.load15, "0.34") == 0);

	/* --- /proc/stat cpu line: total=sum, idle=idle+iowait --- */
	unsigned long long total = 0, idle = 0;
	CHECK(unifi_sysinfo_parse_stat("cpu  299763 0 274935 6206061 168 0 9523 0 0 0\n"
	                               "cpu0 1 2 3\n", &total, &idle) == 0);
	CHECK(total == 299763ULL + 274935 + 6206061 + 168 + 9523);
	CHECK(idle  == 6206061ULL + 168);
	CHECK(unifi_sysinfo_parse_stat("intr 1 2 3\n", &total, &idle) == -1);

	/* --- wl chanspec: channel + width --- */
	unifi_radio_stats r;
	memset(&r, 0, sizeof r);
	unifi_radio_stats_parse_chanspec("36/80 (0xe02a)\n", &r);
	CHECK(r.channel == 36 && r.width == 80 && r.valid);
	memset(&r, 0, sizeof r);
	unifi_radio_stats_parse_chanspec("5u (0x1903)\n", &r);
	CHECK(r.channel == 5 && r.width == 40);
	memset(&r, 0, sizeof r);
	unifi_radio_stats_parse_chanspec("6 (0x1006)\n", &r);
	CHECK(r.channel == 6 && r.width == 20);

	/* --- wl chanim_stats v3: utilization + noise from the data row --- */
	memset(&r, 0, sizeof r);
	unifi_radio_stats_parse_chanim(
		"version: 3 \n"
		"chanspec tx   inbss   obss   nocat   nopkt   doze     txop     goodtx  "
		"badtx   glitch   badplcp  knoise  idle  timestamp\n"
		"0xe02a\t1\t0\t4\t5\t1\t0\t89\t0\t0\t28\t28\t-86\t90\t22334236\n", &r);
	CHECK(r.cu_total   == 10);      /* 100 - idle(90) */
	CHECK(r.cu_self_tx == 1);       /* tx */
	CHECK(r.cu_self_rx == 0);       /* inbss */
	CHECK(r.cu_interf  == 10);      /* obss(4)+nocat(5)+nopkt(1) */
	CHECK(r.noise      == -86);     /* knoise */

	/* --- wl txpwr1: the dBm figure, rounded --- */
	memset(&r, 0, sizeof r);
	unifi_radio_stats_parse_txpwr(
		"TxPower is 127 qdbm, 31.75 dbm, 1496 mW  Override is Off\n", &r);
	CHECK(r.tx_power == 32);

	/* --- wl phy_tempsense --- */
	memset(&r, 0, sizeof r);
	unifi_radio_stats_parse_temp("48 (0x30)\n", &r);
	CHECK(r.temp_c == 48);

	/* --- /proc/net/dev: rx fields 0,1 ; tx fields 8,9 --- */
	unsigned long long rxb = 0, rxp = 0, txb = 0, txp = 0;
	const char *netdev =
		"Inter-|   Receive                                                |  Transmit\n"
		" face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets\n"
		"    lo:  12345      67    0    0    0     0          0         0   12345      67\n"
		"  eth0: 900001     111    0    0    0     0          0         5  700002     222 0 0 0 0 0 0\n";
	CHECK(unifi_sysinfo_parse_netdev(netdev, "eth0", &rxb, &rxp, &txb, &txp) == 0);
	CHECK(rxb == 900001 && rxp == 111 && txb == 700002 && txp == 222);
	CHECK(unifi_sysinfo_parse_netdev(netdev, "eth9", &rxb, &rxp, &txb, &txp) == -1);

	TEST_DONE("test_sysinfo");
}
