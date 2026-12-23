package ax10adapter

import (
	"fmt"
	"strconv"
	"strings"
)

type radioInfo struct {
	band    string
	channel string
	country string // ISO numeric as the controller sends it
}

// iso3166 maps the numeric country code the controller sends to hostapd's
// alpha-2 country_code. Extend as needed.
var iso3166 = map[string]string{
	"840": "US", "276": "DE", "250": "FR", "826": "GB", "724": "ES",
	"380": "IT", "528": "NL", "056": "BE", "372": "IE", "620": "PT",
	"756": "CH", "040": "AT", "208": "DK", "752": "SE", "578": "NO",
	"124": "CA", "392": "JP", "036": "AU", "554": "NZ",
}

func hwMode(b string) string {
	if b == "2g" {
		return "g"
	}
	return "a"
}

func defaultChannel(b string) string {
	if b == "2g" {
		return "1"
	}
	return "36"
}

// HostapdConf renders a strategy-B hostapd.conf for one managed VAP (driver
// nl80211, bridged onto the VAP VLAN). The result includes the PSK because a
// real conf needs it; callers must treat it as a secret (write mode 600,
// never log).
func (p Plan) HostapdConf(ap WiFiAP) string {
	ri := p.radios[ap.Phy]
	var b strings.Builder
	w := func(f string, a ...any) { fmt.Fprintf(&b, f+"\n", a...) }
	w("driver=nl80211")
	w("interface=%s", ap.Ifname)
	w("bridge=%s", ap.BridgeName)
	w("ctrl_interface=/var/run/hostapd")
	w("hw_mode=%s", hwMode(ap.Band))
	ch := ri.channel
	if _, err := strconv.Atoi(ch); err != nil { // "auto" or empty
		ch = defaultChannel(ap.Band)
		w("# controller channel=auto; defaulted (ACS to verify on brcm/nl80211)")
	}
	w("channel=%s", ch)
	if cc := iso3166[ri.country]; cc != "" {
		w("country_code=%s", cc)
		w("ieee80211d=1")
		if ap.Band == "5g" {
			w("ieee80211h=1")
		}
	}
	w("beacon_int=100")
	w("wmm_enabled=1")
	w("ssid=%s", ap.SSID)
	w("auth_algs=1")
	if ap.Hidden {
		w("ignore_broadcast_ssid=1")
	} else {
		w("ignore_broadcast_ssid=0")
	}
	switch {
	case ap.Security == "open":
		// no wpa lines
	case strings.Contains(ap.Security, "sae"):
		w("wpa=2")
		w("wpa_key_mgmt=SAE")
		w("rsn_pairwise=CCMP")
		w("ieee80211w=2")
		w("sae_password=%s", ap.psk)
	default: // wpa2-psk
		w("wpa=2")
		w("wpa_key_mgmt=WPA-PSK")
		w("wpa_pairwise=CCMP")
		w("rsn_pairwise=CCMP")
		w("wpa_passphrase=%s", ap.psk)
	}
	return b.String()
}
