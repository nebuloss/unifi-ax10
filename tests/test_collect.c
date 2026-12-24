#include "unifi/collect.h"
#include "test_util.h"

#include <string.h>
#include <stdlib.h>

int main(void)
{
	/* `iwinfo <if> info` (format captured from the real AX10, values faked). */
	const char *info =
		"wl0.1     ESSID: \"LabNet-5G\"\n"
		"          Access Point: 02:AA:BB:CC:DD:01\n"
		"          Mode: Master  Channel: 36 (5.180 GHz)\n"
		"          Tx-Power: 32 dBm  Link Quality: unknown/unknown\n"
		"          Signal: -62 dBm  Noise: -85 dBm\n"
		"          Encryption: WPA2 PSK (CCMP)\n"
		"          Type: wl  HW Mode(s): 802.11an/ac/ax\n";
	unifi_radio_state r;
	unifi_collect_parse_info("wl0.1", info, &r);
	CHECK(strcmp(r.ifname, "wl0.1") == 0);
	CHECK(strcmp(r.ssid, "LabNet-5G") == 0);
	CHECK(strcmp(r.bssid, "02:AA:BB:CC:DD:01") == 0);
	CHECK(r.channel == 36);
	CHECK(r.freq_mhz == 5180);
	CHECK(r.tx_power == 32);
	CHECK(strcmp(r.mode, "Master") == 0);
	CHECK(strcmp(r.driver, "wl") == 0);

	/* `iwinfo <if> assoclist` with two stations. */
	const char *al =
		"02:11:22:33:44:55  -55 dBm / -85 dBm (SNR 30)  2000 ms ago\n"
		"\tRX: 6.0 MBit/s                                 15554 Pkts.\n"
		"\tTX: 720.5 MBit/s                              117338 Pkts.\n"
		"\n"
		"02:66:77:88:99:AA  -66 dBm / -85 dBm (SNR 19)  0 ms ago\n"
		"\tRX: 648.5 MBit/s                              863846 Pkts.\n"
		"\tTX: 300.0 MBit/s                              904696 Pkts.\n";
	unifi_station *sts = NULL;
	int n = unifi_collect_parse_assoclist(al, &sts);
	CHECK(n == 2);
	CHECK(strcmp(sts[0].mac, "02:11:22:33:44:55") == 0);
	CHECK(sts[0].signal == -55);
	CHECK(sts[0].noise == -85);
	CHECK(sts[0].inact_ms == 2000);
	CHECK(sts[0].rx_rate > 5.9 && sts[0].rx_rate < 6.1);
	CHECK(sts[0].tx_rate > 720.4 && sts[0].tx_rate < 720.6);
	CHECK(sts[1].signal == -66);
	CHECK(sts[1].inact_ms == 0);
	CHECK(sts[1].tx_rate > 299.9 && sts[1].tx_rate < 300.1);
	free(sts);

	/* empty list */
	unifi_station *none = NULL;
	CHECK(unifi_collect_parse_assoclist("No station connected\n", &none) == 0);
	free(none);

	TEST_DONE("test_collect");
}
