/* Tier 0: unifi_reconcile actuates only the delta between the live plan and a
 * pushed one. The guarantees under test: an unchanged push emits no commands at
 * all, a one-radio change touches only that radio (never the other, stable one
 * -- the wl1.3-teardown regression), and added/removed VLANs move exactly their
 * own subif + bridge. Uses the sim backend, which records mutating commands. */
#include "unifi/apply.h"
#include "unifi/plan.h"
#include "unifi/syscfg.h"
#include "unifi/platform.h"
#include "test_util.h"

#include <string.h>

/* Two radios (wl0 5GHz, wl1 2.4GHz), one VAP each, both bridged onto VLAN 20. */
#define CFG_A \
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

/* CFG_A with only the 2.4GHz SSID changed -> only wl1's conf differs. */
#define CFG_C \
	"vlan.1.devname=eth0\nvlan.1.id=20\n" \
	"bridge.1.devname=br.20\nbridge.1.port.1.devname=ra0\nbridge.1.port.2.devname=rai0\n" \
	"radio.1.devname=ra0\nradio.1.phyname=wl0\nradio.1.ieee_mode=11ac\n" \
	"radio.1.channel=36\nradio.1.countrycode=840\n" \
	"radio.2.devname=rai0\nradio.2.phyname=wl1\nradio.2.ieee_mode=11ng\n" \
	"radio.2.channel=6\nradio.2.countrycode=840\n" \
	"aaa.1.devname=ra0\naaa.1.ssid=Net5\naaa.1.wpa=2\n" \
	"aaa.1.wpa.key.1.mgmt=WPA-PSK\naaa.1.wpa.psk=placeholder5\naaa.1.br.devname=br.20\n" \
	"aaa.2.devname=rai0\naaa.2.ssid=Net24-changed\naaa.2.wpa=2\n" \
	"aaa.2.wpa.key.1.mgmt=WPA-PSK\naaa.2.wpa.psk=placeholder6\naaa.2.br.devname=br.20\n"

/* CFG_A plus an extra VLAN 30 uplink (adds one subif + one bridge, no VAP). */
#define CFG_D CFG_A "vlan.2.devname=eth0\nvlan.2.id=30\n"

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

/* Reconcile old->neu on a fresh sim and return it (caller destroys). */
static unifi_platform *reconcile(const char *old_text, const char *new_text)
{
	unifi_plan op, np;
	plan_of(old_text, &op);
	plan_of(new_text, &np);
	unifi_platform *p = unifi_platform_sim_new(NULL);
	unifi_reconcile(p, &op, &np);
	return p;
}

int main(void)
{
	/* 1. No-op: reconciling a config with itself must emit nothing at all. */
	unifi_platform *p = reconcile(CFG_A, CFG_A);
	CHECK(unifi_sim_command_count(p) == 0);
	p->destroy(p);

	/* 2. One-radio change: only wl1 is restarted; wl0 is never mentioned, and no
	 *    VLAN subif/bridge is touched. */
	p = reconcile(CFG_A, CFG_C);
	CHECK(count_cmd(p, "write_file /tmp/wl1_ax10.conf") == 1);
	CHECK(count_cmd(p, "hostapd -B /tmp/wl1_ax10.conf") == 1);
	CHECK(count_cmd(p, "wl0") == 0);                  /* 5GHz radio untouched */
	CHECK(count_cmd(p, "write_file /tmp/wl0_ax10.conf") == 0);
	CHECK(count_cmd(p, "ip link add") == 0);
	CHECK(count_cmd(p, "ip link del") == 0);
	CHECK(count_cmd(p, "brctl addbr") == 0);
	CHECK(count_cmd(p, "brctl delbr") == 0);
	p->destroy(p);

	/* 3. Added VLAN: exactly its subif + bridge are created; radios untouched. */
	p = reconcile(CFG_A, CFG_D);
	CHECK(count_cmd(p, "ip link add link eth0 name eth0.30 type vlan id 30") == 1);
	CHECK(count_cmd(p, "ip link set eth0.30 up") == 1);
	CHECK(count_cmd(p, "brctl addbr brv30") == 1);
	CHECK(count_cmd(p, "brctl addif brv30 eth0.30") == 1);
	CHECK(count_cmd(p, "ifconfig brv30 up") == 1);
	CHECK(count_cmd(p, "hostapd -B") == 0);           /* no radio changed */
	CHECK(count_cmd(p, "brv20") == 0);                /* existing VLAN untouched */
	p->destroy(p);

	/* 4. Removed VLAN (the auto-revert direction): exactly its bridge + subif are
	 *    torn down; radios untouched. */
	p = reconcile(CFG_D, CFG_A);
	CHECK(count_cmd(p, "ifconfig brv30 down") == 1);
	CHECK(count_cmd(p, "brctl delbr brv30") == 1);
	CHECK(count_cmd(p, "ip link del eth0.30") == 1);
	CHECK(count_cmd(p, "hostapd -B") == 0);
	CHECK(count_cmd(p, "eth0.20") == 0);              /* kept VLAN untouched */
	p->destroy(p);

	TEST_DONE("test_reconcile");
}
