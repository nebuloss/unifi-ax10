/* End-to-end: run the agent against the simulated controller with a scripted
 * adoption, and assert the apply produced the right device commands - no
 * hardware involved. */
#include "unifi/agent.h"
#include "unifi/platform.h"
#include "test_util.h"

#include <string.h>

/* The pushed system_cfg (raw newlines are fine inside our JSON string values). */
#define SYSCFG \
	"vlan.1.devname=eth0\nvlan.1.id=20\n" \
	"bridge.1.devname=br.20\nbridge.1.port.1.devname=ra0\n" \
	"radio.1.devname=ra0\nradio.1.phyname=wl0\nradio.1.ieee_mode=11ac\n" \
	"radio.1.channel=36\nradio.1.countrycode=840\n" \
	"aaa.1.devname=ra0\naaa.1.ssid=LabNet-5G\naaa.1.wpa=2\n" \
	"aaa.1.wpa.key.1.mgmt=WPA-PSK\naaa.1.wpa.psk=placeholder5\naaa.1.br.devname=br.20\n" \
	"aaa.2.devname=ra0\naaa.2.ssid=LabNet-IoT\naaa.2.wpa=2\n" \
	"aaa.2.wpa.key.1.mgmt=WPA-PSK\naaa.2.wpa.psk=placeholder6\naaa.2.br.devname=br.20\n"

static const char *REPLY_ADOPT =
	"{\"_type\":\"setparam\",\"server_time_in_utc\":\"0\","
	"\"mgmt_cfg\":\"authkey=00112233445566778899aabbccddeeff\n"
	"use_aes_gcm=true\ncfgversion=simcfg1\","
	"\"system_cfg\":\"" SYSCFG "\"}";

static const char *REPLY_NOOP = "{\"_type\":\"noop\",\"interval\":10}";

static int count_cmd(unifi_platform *p, const char *needle)
{
	int hits = 0, n = unifi_sim_command_count(p);
	for (int i = 0; i < n; i++) {
		const char *c = unifi_sim_command(p, i);
		if (c && strstr(c, needle))
			hits++;
	}
	return hits;
}

int main(void)
{
	const char *replies[] = { REPLY_ADOPT, REPLY_NOOP };
	unifi_sim_opts sopts = {
		.mac = "9c:53:22:00:00:01",
		.ipv4 = "10.0.0.154",
		.replies = replies,
		.nreplies = 2,
	};
	unifi_platform *p = unifi_platform_sim_new(&sopts);
	CHECK(p != NULL);

	unifi_agent_opts o = {0};
	o.mac_iface = "br-lan";   /* resolved from the simulator */
	o.url = "http://sim/inform";
	o.hostname = "ax10-sim";
	o.every_sec = 0;
	o.iterations = 2;
	o.broadcast = 1;
	o.apply = 1;

	unifi_agent *a = unifi_agent_new(&o, p);
	CHECK(a != NULL);
	if (a) {
		unifi_agent_run(a);

		/* adoption pushed a config -> it was applied exactly once */
		CHECK(count_cmd(p, "ip link add link eth0 name eth0.20") == 1);
		CHECK(count_cmd(p, "brctl addbr brv20") == 1);
		CHECK(count_cmd(p, "ifconfig brv20 up") == 1);
		CHECK(count_cmd(p, "hostapd -B /tmp/wl0_ax10.conf") == 1);
		CHECK(count_cmd(p, "write_file /tmp/wl0_ax10.conf") == 1);
		/* the 2nd BSS on the radio (wl0.3) is a dynamic brcm child vif: apply
		 * must instantiate it (wlconf up) *before* hostapd binds it, then
		 * nudge it up - guards the wl1.3/wl0.3 "stuck at 2 vaps" regression */
		CHECK(count_cmd(p, "wlconf wl0.3 up") == 1);
		CHECK(count_cmd(p, "wl -i wl0.3 bss up") == 1);
		/* discovery broadcast went out each iteration */
		CHECK(count_cmd(p, "udp_send 255.255.255.255:10001") == 2);
		CHECK(count_cmd(p, "udp_send 233.89.188.1:10001") == 2);

		unifi_agent_free(a);
	}
	p->destroy(p);
	TEST_DONE("test_agent_sim");
}
