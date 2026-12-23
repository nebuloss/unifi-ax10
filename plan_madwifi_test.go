package ax10adapter

import (
	"os"
	"strings"
	"testing"
)

// TestComputeMadwifi covers a real-shape (madwifi/ath) controller config: VAPs
// named ath0/ath1/ath2 linked to radios via radio.N.devname + virtual, with the
// VAP bridge given explicitly by aaa.N.br.devname. Regression for the bug where
// such VAPs resolved to no band/radio/bridge.
func TestComputeMadwifi(t *testing.T) {
	raw, err := os.ReadFile("testdata/system_cfg_madwifi.txt")
	if err != nil {
		t.Fatal(err)
	}
	p := Compute(ParseCfg(string(raw)))

	if len(p.VLANSubifs) != 2 {
		t.Errorf("VLANSubifs = %d, want 2 (eth0.20, eth0.30)", len(p.VLANSubifs))
	}
	if len(p.WiFiAPs) != 3 {
		t.Fatalf("WiFiAPs = %d, want 3", len(p.WiFiAPs))
	}

	byDev := map[string]WiFiAP{}
	for _, ap := range p.WiFiAPs {
		byDev[ap.Devname] = ap
	}
	want := map[string]struct {
		band, radio, ifname string
		vid                 int
	}{
		"ath0": {"2g", "wl1", "wl1.1", 20}, // test-user, 2.4 GHz, VLAN 20
		"ath1": {"5g", "wl0", "wl0.1", 20}, // test-user, 5 GHz,   VLAN 20
		"ath2": {"2g", "wl1", "wl1.3", 30}, // test-iot,  2.4 GHz, VLAN 30 (wlN.2 does not exist)
	}
	for dev, w := range want {
		ap, ok := byDev[dev]
		if !ok {
			t.Errorf("no VAP %s in plan", dev)
			continue
		}
		if ap.Band != w.band || ap.AX10Radio != w.radio || ap.Ifname != w.ifname || ap.VID != w.vid {
			t.Errorf("%s = band %q radio %q ifname %q vid %d; want %q %q %q %d",
				dev, ap.Band, ap.AX10Radio, ap.Ifname, ap.VID, w.band, w.radio, w.ifname, w.vid)
		}
		if ap.Security != "wpa2-psk" {
			t.Errorf("%s security = %q, want wpa2-psk", dev, ap.Security)
		}
		if !ap.HasPSK {
			t.Errorf("%s HasPSK = false, want true", dev)
		}
	}
	if !byDev["ath2"].Hidden {
		t.Errorf("ath2 (test-iot) should be hidden")
	}
	if byDev["ath0"].Hidden {
		t.Errorf("ath0 should not be hidden")
	}
	if strings.Contains(p.Dump(), "fakepsk") {
		t.Errorf("Dump leaked a PSK value")
	}
}

// TestApplyBringsUpExtraBSS checks that the second VAP on a radio (the Broadcom
// bss= child wl1.3, which defaults down) is explicitly brought up on apply and
// returned to idle on revert, while the primary VAP is left to hostapd.
func TestApplyBringsUpExtraBSS(t *testing.T) {
	raw, err := os.ReadFile("testdata/system_cfg_madwifi.txt")
	if err != nil {
		t.Fatal(err)
	}
	p := Compute(ParseCfg(string(raw)))

	var apply, revert []string
	for _, s := range p.ApplySteps() {
		apply = append(apply, s.Cmd)
	}
	for _, s := range p.RevertSteps() {
		revert = append(revert, s.Cmd)
	}
	joinA, joinR := strings.Join(apply, "\n"), strings.Join(revert, "\n")

	if !strings.Contains(joinA, "wl -i wl1.3 bss up") {
		t.Errorf("apply should bring up extra BSS wl1.3:\n%s", joinA)
	}
	if strings.Contains(joinA, "wl -i wl1.1 bss up") || strings.Contains(joinA, "wl -i wl0.1 bss up") {
		t.Errorf("apply must not nudge a primary BSS (hostapd owns it):\n%s", joinA)
	}
	if !strings.Contains(joinR, "wl -i wl1.3 bss down") {
		t.Errorf("revert should return extra BSS wl1.3 to idle:\n%s", joinR)
	}
}
