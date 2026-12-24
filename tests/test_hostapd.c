#include "unifi/hostapd.h"
#include "unifi/plan.h"
#include "unifi/syscfg.h"
#include "test_util.h"

#include <string.h>
#include <stdlib.h>

static const char *CFG =
	"bridge.1.devname=br.20\nbridge.1.port.1.devname=ra0\n"
	"radio.1.devname=ra0\nradio.1.phyname=wl0\nradio.1.ieee_mode=11ac\n"
	"radio.1.channel=36\nradio.1.countrycode=840\n"
	"aaa.1.devname=ra0\naaa.1.ssid=LabNet-5G\naaa.1.wpa=2\n"
	"aaa.1.wpa.key.1.mgmt=WPA-PSK\naaa.1.wpa.psk=placeholder5\naaa.1.br.devname=br.20\n";

int main(void)
{
	unifi_cfg c;
	unifi_cfg_parse(CFG, &c);
	unifi_plan pl;
	unifi_plan_compute(&c, &pl);

	char *conf = unifi_hostapd_conf(&pl, "wl0");
	CHECK(conf != NULL);
	if (conf) {
		CHECK(strstr(conf, "driver=nl80211") != NULL);
		CHECK(strstr(conf, "interface=wl0.1") != NULL);
		CHECK(strstr(conf, "hw_mode=a") != NULL);
		CHECK(strstr(conf, "channel=36") != NULL);
		CHECK(strstr(conf, "ssid=LabNet-5G") != NULL);
		CHECK(strstr(conf, "country_code=US") != NULL);
		CHECK(strstr(conf, "wpa_passphrase=placeholder5") != NULL);
		CHECK(strstr(conf, "bridge=brv20") != NULL);
		/* the vendor hostapd build rejects these - never emit them */
		CHECK(strstr(conf, "ieee80211n") == NULL);
		CHECK(strstr(conf, "ht_capab") == NULL);
		CHECK(strstr(conf, "vht_") == NULL);
		free(conf);
	}

	CHECK(unifi_hostapd_conf(&pl, "wl1") == NULL);  /* no VAP on wl1 */

	unifi_cfg_free(&c);
	TEST_DONE("test_hostapd");
}
