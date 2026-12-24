#include "unifi/plan.h"
#include "unifi/syscfg.h"
#include "test_util.h"

#include <string.h>

static const char *CFG =
	"vlan.1.devname=eth0\nvlan.1.id=20\n"
	"vlan.2.devname=eth0\nvlan.2.id=30\n"
	"bridge.1.devname=br.20\nbridge.1.port.1.devname=ra0\n"
	"bridge.2.devname=br.30\nbridge.2.port.1.devname=rai0\n"
	"radio.1.devname=ra0\nradio.1.phyname=wl0\nradio.1.ieee_mode=11ac\n"
	"radio.1.channel=36\nradio.1.countrycode=840\n"
	"radio.2.devname=rai0\nradio.2.phyname=wl1\nradio.2.ieee_mode=11ng\n"
	"radio.2.channel=6\nradio.2.countrycode=840\n"
	"aaa.1.devname=ra0\naaa.1.ssid=LabNet-5G\naaa.1.wpa=2\n"
	"aaa.1.wpa.key.1.mgmt=WPA-PSK\naaa.1.wpa.psk=placeholder5\naaa.1.br.devname=br.20\n"
	"aaa.2.devname=rai0\naaa.2.ssid=LabNet-24G\naaa.2.wpa=2\n"
	"aaa.2.wpa.key.1.mgmt=WPA-PSK\naaa.2.wpa.psk=placeholder24\naaa.2.br.devname=br.30\n";

static const unifi_vap *find_vap(const unifi_plan *pl, const char *dev)
{
	for (int i = 0; i < pl->nvap; i++)
		if (strcmp(pl->vaps[i].devname, dev) == 0)
			return &pl->vaps[i];
	return NULL;
}

int main(void)
{
	unifi_cfg c;
	unifi_cfg_parse(CFG, &c);
	unifi_plan pl;
	unifi_plan_compute(&c, &pl);

	CHECK(pl.nsubif == 2);
	CHECK(pl.nvid == 2);
	CHECK(pl.nvap == 2);

	const unifi_vap *v5 = find_vap(&pl, "ra0");
	CHECK(v5 != NULL);
	if (v5) {
		CHECK(strcmp(v5->band, "5g") == 0);
		CHECK(strcmp(v5->radio, "wl0") == 0);
		CHECK(strcmp(v5->ifname, "wl0.1") == 0);
		CHECK(strcmp(v5->bridge, "brv20") == 0);
		CHECK(strcmp(v5->security, "wpa2-psk") == 0);
		CHECK(v5->vid == 20);
		CHECK(v5->has_psk == 1);
	}

	const unifi_vap *v24 = find_vap(&pl, "rai0");
	CHECK(v24 != NULL);
	if (v24) {
		CHECK(strcmp(v24->band, "2g") == 0);
		CHECK(strcmp(v24->radio, "wl1") == 0);
		CHECK(strcmp(v24->ifname, "wl1.1") == 0);
		CHECK(strcmp(v24->bridge, "brv30") == 0);
		CHECK(v24->vid == 30);
	}

	char radios[4][8];
	int nr = unifi_plan_managed_radios(&pl, radios);
	CHECK(nr == 2);
	CHECK(strcmp(radios[0], "wl0") == 0 && strcmp(radios[1], "wl1") == 0);

	unifi_cfg_free(&c);
	TEST_DONE("test_plan");
}
