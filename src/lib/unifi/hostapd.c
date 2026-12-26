#include "unifi/hostapd.h"
#include "unifi/buf.h"

#include <string.h>

static const char *iso3166(const char *num)
{
	static const struct { const char *n, *a; } m[] = {
		{"840", "US"}, {"276", "DE"}, {"250", "FR"}, {"826", "GB"},
		{"724", "ES"}, {"380", "IT"}, {"528", "NL"}, {"056", "BE"},
		{"372", "IE"}, {"620", "PT"}, {"756", "CH"}, {"040", "AT"},
		{"208", "DK"}, {"752", "SE"}, {"578", "NO"}, {"124", "CA"},
		{"392", "JP"}, {"036", "AU"}, {"554", "NZ"}, {NULL, NULL}
	};
	if (!num)
		return "";
	for (int i = 0; m[i].n; i++)
		if (strcmp(m[i].n, num) == 0)
			return m[i].a;
	return "";
}

static void vap_block(unifi_buf *b, const unifi_vap *ap)
{
	unifi_buf_printf(b, "bridge=%s\n", ap->bridge);
	unifi_buf_printf(b, "ctrl_interface=/var/run/hostapd\n");
	unifi_buf_printf(b, "ssid=%s\n", ap->ssid);
	unifi_buf_printf(b, "wmm_enabled=1\n");
	unifi_buf_printf(b, "auth_algs=1\n");
	if (ap->hidden)
		unifi_buf_printf(b, "ignore_broadcast_ssid=1\n");
	int sae = 0;
	if (strcmp(ap->security, "open") == 0) {
		/* no wpa */
	} else if (strstr(ap->security, "sae")) {
		sae = 1;
		unifi_buf_printf(b, "wpa=2\n");
		unifi_buf_printf(b, "wpa_key_mgmt=SAE\n");
		unifi_buf_printf(b, "rsn_pairwise=CCMP\n");
		unifi_buf_printf(b, "sae_password=%s\n", ap->psk);
	} else {
		unifi_buf_printf(b, "wpa=2\n");
		unifi_buf_printf(b, "wpa_key_mgmt=WPA-PSK\n");
		unifi_buf_printf(b, "wpa_pairwise=CCMP\n");
		unifi_buf_printf(b, "rsn_pairwise=CCMP\n");
		unifi_buf_printf(b, "wpa_passphrase=%s\n", ap->psk);
	}

	/* Management-frame protection: SAE mandates it, otherwise honor the
	 * controller's pmf setting (0 off / 1 optional / 2 required). */
	int w = sae ? 2 : ap->pmf;
	if (w > 0)
		unifi_buf_printf(b, "ieee80211w=%d\n", w);

	/* 802.11v BSS Transition Management - lets the controller steer clients
	 * between APs. Supported by this hostapd build. */
	if (ap->bss_transition)
		unifi_buf_printf(b, "bss_transition=1\n");

	/* 802.11k Radio Resource Measurement - neighbor/beacon reports to speed
	 * client-driven roaming decisions. */
	if (ap->rrm) {
		unifi_buf_printf(b, "rrm_neighbor_report=1\n");
		unifi_buf_printf(b, "rrm_beacon_report=1\n");
	}

	/* 802.11r fast transition: this vendor hostapd lacks ft_psk, so honoring
	 * the flag would stop the radio from starting. Record intent, emit nothing
	 * that hostapd would reject. */
	if (ap->ft)
		unifi_buf_printf(b, "# 802.11r (FT-PSK) requested; unsupported on this hostapd build - skipped\n");
}

char *unifi_hostapd_conf(const unifi_plan *pl, const char *radio)
{
	/* Gather the managed VAPs on this radio, sorted by allocated ifname. */
	const unifi_vap *aps[8];
	int n = 0;
	for (int i = 0; i < pl->nvap; i++)
		if (strcmp(pl->vaps[i].radio, radio) == 0 && pl->vaps[i].ifname[0] &&
		    pl->vaps[i].vid > 0 && n < 8)
			aps[n++] = &pl->vaps[i];
	for (int a = 0; a < n; a++)
		for (int b = a + 1; b < n; b++)
			if (strcmp(aps[b]->ifname, aps[a]->ifname) < 0) {
				const unifi_vap *t = aps[a];
				aps[a] = aps[b];
				aps[b] = t;
			}
	if (n == 0)
		return NULL;

	unifi_buf b;
	unifi_buf_init(&b);
	unifi_buf_printf(&b, "driver=nl80211\n");
	unifi_buf_printf(&b, "interface=%s\n", aps[0]->ifname);
	unifi_buf_printf(&b, "hw_mode=%s\n", strcmp(aps[0]->band, "2g") == 0 ? "g" : "a");

	const char *ch = aps[0]->channel;
	int numeric = (ch && *ch);
	for (const char *q = ch; q && *q; q++)
		if (*q < '0' || *q > '9') {
			numeric = 0;
			break;
		}
	if (!numeric) {
		unifi_buf_printf(&b, "# controller channel=auto; defaulted (brcm ACS to verify)\n");
		unifi_buf_printf(&b, "channel=%s\n", strcmp(aps[0]->band, "2g") == 0 ? "1" : "36");
	} else {
		unifi_buf_printf(&b, "channel=%s\n", ch);
	}

	const char *cc = iso3166(aps[0]->country);
	if (*cc) {
		unifi_buf_printf(&b, "country_code=%s\n", cc);
		unifi_buf_printf(&b, "ieee80211d=1\n");
		if (strcmp(aps[0]->band, "5g") == 0)
			unifi_buf_printf(&b, "ieee80211h=1\n");
	}

	vap_block(&b, aps[0]);
	for (int i = 1; i < n; i++) {
		unifi_buf_printf(&b, "\nbss=%s\n", aps[i]->ifname);
		vap_block(&b, aps[i]);
	}
	return unifi_buf_steal(&b);
}
