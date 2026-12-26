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

	/* Roaming + PMF capability flags (Tier 3/4). bss_transition + 11k enabled,
	 * pmf optional, ft enabled (must be noted, never emitted). */
	static const char *CFG2 =
		"bridge.1.devname=br.20\nbridge.1.port.1.devname=ra0\n"
		"radio.1.devname=ra0\nradio.1.phyname=wl0\nradio.1.ieee_mode=11ac\n"
		"radio.1.channel=36\nradio.1.countrycode=840\n"
		"aaa.1.devname=ra0\naaa.1.ssid=LabNet-5G\naaa.1.wpa=2\n"
		"aaa.1.wpa.key.1.mgmt=WPA-PSK\naaa.1.wpa.psk=placeholder5\naaa.1.br.devname=br.20\n"
		"aaa.1.bss_transition=enabled\naaa.1.11k.status=enabled\n"
		"aaa.1.pmf.status=optional\naaa.1.ft.status=enabled\n";
	unifi_cfg c2;
	unifi_cfg_parse(CFG2, &c2);
	unifi_plan pl2;
	unifi_plan_compute(&c2, &pl2);
	char *conf2 = unifi_hostapd_conf(&pl2, "wl0");
	CHECK(conf2 != NULL);
	if (conf2) {
		CHECK(strstr(conf2, "bss_transition=1") != NULL);
		CHECK(strstr(conf2, "rrm_neighbor_report=1") != NULL);
		CHECK(strstr(conf2, "rrm_beacon_report=1") != NULL);
		CHECK(strstr(conf2, "ieee80211w=1") != NULL);     /* optional */
		CHECK(strstr(conf2, "# 802.11r") != NULL);         /* noted as a comment */
		CHECK(strstr(conf2, "ft_psk=") == NULL);           /* never a real FT directive */
		CHECK(strstr(conf2, "mobility_domain") == NULL);
		CHECK(strstr(conf2, "\nft_over_ds") == NULL);
		free(conf2);
	}
	unifi_cfg_free(&c2);

	/* SAE must force PMF required even when the controller sets nothing. */
	static const char *CFG3 =
		"bridge.1.devname=br.20\nbridge.1.port.1.devname=ra0\n"
		"radio.1.devname=ra0\nradio.1.phyname=wl0\nradio.1.ieee_mode=11ac\n"
		"radio.1.channel=36\nradio.1.countrycode=840\n"
		"aaa.1.devname=ra0\naaa.1.ssid=LabNet-WPA3\naaa.1.wpa=3\n"
		"aaa.1.wpa.key.1.mgmt=SAE\naaa.1.wpa.psk=placeholder6\naaa.1.br.devname=br.20\n";
	unifi_cfg c3;
	unifi_cfg_parse(CFG3, &c3);
	unifi_plan pl3;
	unifi_plan_compute(&c3, &pl3);
	char *conf3 = unifi_hostapd_conf(&pl3, "wl0");
	CHECK(conf3 != NULL);
	if (conf3) {
		CHECK(strstr(conf3, "wpa_key_mgmt=SAE") != NULL);
		CHECK(strstr(conf3, "ieee80211w=2") != NULL);
		free(conf3);
	}
	unifi_cfg_free(&c3);

	TEST_DONE("test_hostapd");
}
