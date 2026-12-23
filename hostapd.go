package ax10adapter

import (
	"fmt"
	"sort"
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

// radioAPs returns the managed VAPs (VID>0, with an allocated Ifname) that share
// the given AX10 radio, ordered by ifname so the primary (wlN.1) comes first.
func (p Plan) radioAPs(radio string) []WiFiAP {
	var aps []WiFiAP
	for _, ap := range p.WiFiAPs {
		if ap.AX10Radio == radio && ap.Ifname != "" && ap.VID > 0 {
			aps = append(aps, ap)
		}
	}
	sort.SliceStable(aps, func(i, j int) bool { return aps[i].Ifname < aps[j].Ifname })
	return aps
}

// ManagedRadios lists the AX10 radios (wl0/wl1) that carry at least one managed
// VAP, each with its VAPs (primary first). This is the unit of apply: one
// hostapd instance per radio.
func (p Plan) ManagedRadios() map[string][]WiFiAP {
	out := map[string][]WiFiAP{}
	for _, ap := range p.WiFiAPs {
		if ap.AX10Radio != "" && ap.Ifname != "" && ap.VID > 0 {
			out[ap.AX10Radio] = nil
		}
	}
	for r := range out {
		out[r] = p.radioAPs(r)
	}
	return out
}

// HostapdConf renders the hostapd.conf for the whole radio that ap belongs to:
// ap's radio's primary VAP as interface=, the rest as bss= children. Kept for
// callers that pass any VAP on the radio; the conf is the radio's, not just
// ap's. Includes PSKs (secret): write mode 600, never log.
func (p Plan) HostapdConf(ap WiFiAP) string {
	return p.HostapdRadioConf(p.radioAPs(ap.AX10Radio))
}

// HostapdRadioConf renders one hostapd.conf for a whole radio: the first VAP as
// interface=, each additional VAP as a bss= child (the vendor's proven
// multi-BSS layout on this Broadcom build). Each VAP keeps its own
// ssid/bridge/security. This build's hostapd handles HT/VHT in the driver and
// rejects ieee80211n/ht_capab/vht_* as unknown config items, so we never emit
// them. Includes PSKs (secret).
func (p Plan) HostapdRadioConf(aps []WiFiAP) string {
	if len(aps) == 0 {
		return ""
	}
	var b strings.Builder
	w := func(f string, a ...any) { fmt.Fprintf(&b, f+"\n", a...) }
	ri := p.radios[aps[0].Phy]
	w("driver=nl80211")
	w("interface=%s", aps[0].Ifname)
	w("hw_mode=%s", hwMode(aps[0].Band))
	ch := ri.channel
	if _, err := strconv.Atoi(ch); err != nil { // "auto" or empty
		ch = defaultChannel(aps[0].Band)
		w("# controller channel=auto; defaulted (brcm ACS to verify)")
	}
	w("channel=%s", ch)
	if cc := iso3166[ri.country]; cc != "" {
		w("country_code=%s", cc)
		w("ieee80211d=1")
		if aps[0].Band == "5g" {
			w("ieee80211h=1")
		}
	}
	// NB: no ieee80211n/ieee80211ac/ht_capab/vht_* — this hostapd build rejects
	// them; the Broadcom driver sets HT/VHT from the radio state.
	p.vapBlock(w, aps[0])
	for _, ap := range aps[1:] {
		w("")
		w("bss=%s", ap.Ifname)
		p.vapBlock(w, ap)
	}
	return b.String()
}

// vapBlock writes the per-VAP lines shared by the interface= primary and each
// bss= child: bridge, ctrl socket, ssid, security.
func (p Plan) vapBlock(w func(string, ...any), ap WiFiAP) {
	w("bridge=%s", ap.BridgeName)
	w("ctrl_interface=/var/run/hostapd")
	w("ssid=%s", ap.SSID)
	w("wmm_enabled=1")
	w("auth_algs=1")
	if ap.Hidden {
		w("ignore_broadcast_ssid=1")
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
}
