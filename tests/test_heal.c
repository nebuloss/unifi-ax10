/* Feature: hostapd liveness watchdog (recover the 2026-12-29 5GHz outage, where
 * a crashed hostapd was never relaunched because reconcile only reacts to a
 * config-text change, never to a dead process).
 *
 * unifi_hostapd_running is the pure detector: is 'hostapd -B <conf>' in the ps
 * listing? unifi_heal_radios relaunches every managed radio whose hostapd is
 * absent. The sim's run_capture returns "" (no process list), which models
 * every radio as dead -- so a two-radio plan must relaunch both, to the correct
 * conf paths, while a plan with no managed radios must touch nothing. The
 * "alive -> leave it alone" guarantee is proven by the pure detector below
 * (a present line reads as running) together with heal's one branch:
 * `if (running) continue;`. */
#include "unifi/apply.h"
#include "unifi/plan.h"
#include "unifi/syscfg.h"
#include "unifi/platform.h"
#include "test_util.h"

#include <string.h>

/* Two radios (wl0 5GHz, wl1 2.4GHz), one VAP each on VLAN 20. */
#define CFG_2RADIO \
	"vlan.1.devname=eth0\nvlan.1.id=20\n" \
	"bridge.1.devname=br.20\nbridge.1.port.1.devname=ra0\nbridge.1.port.2.devname=rai0\n" \
	"radio.1.devname=ra0\nradio.1.phyname=wl0\nradio.1.ieee_mode=11ac\n" \
	"radio.1.channel=36\nradio.1.countrycode=840\n" \
	"radio.2.devname=rai0\nradio.2.phyname=wl1\nradio.2.ieee_mode=11ng\n" \
	"radio.2.channel=6\nradio.2.countrycode=840\n" \
	"aaa.1.devname=ra0\naaa.1.ssid=Net5\naaa.1.wpa=2\n" \
	"aaa.1.wpa.key.1.mgmt=WPA-PSK\naaa.1.wpa.psk=placeholder5\naaa.1.br.devname=br.20\n" \
	"aaa.2.devname=rai0\naaa.2.ssid=Net24\naaa.2.wpa=2\n" \
	"aaa.2.wpa.key.1.mgmt=WPA-PSK\naaa.2.wpa.psk=placeholder6\naaa.2.br.devname=br.20\n"

/* A VLAN uplink but no VAPs -> no managed radios. */
#define CFG_NORADIO "vlan.1.devname=eth0\nvlan.1.id=20\n"

static void plan_of(const char *text, unifi_plan *pl)
{
	unifi_cfg c;
	unifi_cfg_parse(text, &c);
	unifi_plan_compute(&c, pl);
	unifi_cfg_free(&c);
}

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
	/* 1. Pure detector. */
	const char *ps =
		"    1 root     1000 S /sbin/procd\n"
		"    7 root     2000 S ax10 --inform http://10.0.0.3:8080/inform\n"
		"   42 root     3000 S hostapd -B /tmp/wl0_ax10.conf\n";
	CHECK(unifi_hostapd_running(ps, "/tmp/wl0_ax10.conf") == 1);  /* present */
	CHECK(unifi_hostapd_running(ps, "/tmp/wl1_ax10.conf") == 0);  /* absent */
	CHECK(unifi_hostapd_running("", "/tmp/wl0_ax10.conf") == 0);  /* empty ps */
	CHECK(unifi_hostapd_running(ps, "") == 0);                    /* no conf */
	CHECK(unifi_hostapd_running(NULL, "/tmp/wl0_ax10.conf") == 0);
	/* the vendor hostapd (a different conf) must not read as ours */
	CHECK(unifi_hostapd_running("  9 root 1 S hostapd -B /tmp/wl0.1_hapd.conf\n",
	                            "/tmp/wl0_ax10.conf") == 0);

	/* 2. Heal action: sim run_capture returns "" (every radio reads dead), so a
	 *    two-radio plan relaunches both -- exactly one hostapd start each, to the
	 *    right conf paths, and its conf is (re)written. */
	unifi_plan pl;
	plan_of(CFG_2RADIO, &pl);
	unifi_platform *p = unifi_platform_sim_new(NULL);
	unifi_heal_radios(p, &pl);
	CHECK(count_cmd(p, "hostapd -B /tmp/wl0_ax10.conf") == 1);
	CHECK(count_cmd(p, "hostapd -B /tmp/wl1_ax10.conf") == 1);
	CHECK(count_cmd(p, "write_file /tmp/wl0_ax10.conf") == 1);
	CHECK(count_cmd(p, "write_file /tmp/wl1_ax10.conf") == 1);
	p->destroy(p);

	/* 3. No managed radios -> heal issues nothing at all. */
	unifi_plan pl0;
	plan_of(CFG_NORADIO, &pl0);
	p = unifi_platform_sim_new(NULL);
	unifi_heal_radios(p, &pl0);
	CHECK(unifi_sim_command_count(p) == 0);
	p->destroy(p);

	TEST_DONE("test_heal");
}
