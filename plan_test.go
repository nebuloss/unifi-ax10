package ax10adapter

import (
	"os"
	"strings"
	"testing"
)

// redact masks secret lines of a hostapd.conf for display.
func redact(s string) string {
	out := make([]string, 0)
	for _, ln := range strings.Split(s, "\n") {
		if i := strings.IndexByte(ln, '='); i > 0 {
			if k := ln[:i]; k == "wpa_passphrase" || k == "sae_password" {
				ln = k + "=<redacted>"
			}
		}
		out = append(out, ln)
	}
	return strings.Join(out, "\n")
}

func TestComputeFromCapture(t *testing.T) {
	data, err := os.ReadFile("testdata/system_cfg.txt")
	if err != nil {
		t.Fatalf("fixture: %v", err)
	}
	p := Compute(ParseCfg(string(data)))

	if len(p.VLANSubifs) != 1 {
		t.Fatalf("want 1 vlan subif, got %d: %+v", len(p.VLANSubifs), p.VLANSubifs)
	}
	s := p.VLANSubifs[0]
	if s.Parent != "eth0" || s.VID != 20 || s.Name != "eth0.20" {
		t.Errorf("vlan subif = %+v", s)
	}
	wantCmds := []string{
		"vlanctl --if-create-name eth0 eth0.20",
		"vlanctl --if eth0 --rx --tags 1 --filter-vid 20 0 --pop-tag --set-rxif eth0.20 --rule-append",
		"vlanctl --if eth0 --tx --tags 0 --filter-txif eth0.20 --push-tag --set-vid 20 0 --set-pbits 0 0 --rule-append",
	}
	if strings.Join(s.Commands, "\n") != strings.Join(wantCmds, "\n") {
		t.Errorf("vlanctl cmds:\n got %q\nwant %q", s.Commands, wantCmds)
	}

	byName := map[string]Bridge{}
	for _, b := range p.Bridges {
		byName[b.Name] = b
	}
	if b := byName["br0"]; b.VID != 0 || strings.Join(b.Ports, ",") != "eth0" {
		t.Errorf("br0 = %+v", b)
	}
	if b := byName["br0.20"]; b.VID != 20 || strings.Join(b.Ports, ",") != "eth0.20,wifi0ap0,wifi1ap0" {
		t.Errorf("br0.20 = %+v", b)
	}

	if len(p.WiFiAPs) != 2 {
		t.Fatalf("want 2 VAPs, got %d", len(p.WiFiAPs))
	}
	// devname -> {band, ax10 radio, ifname}
	want := map[string][3]string{"wifi0ap0": {"2g", "wl1", "wl1.1"}, "wifi1ap0": {"5g", "wl0", "wl0.1"}}
	var five WiFiAP
	for _, ap := range p.WiFiAPs {
		w := want[ap.Devname]
		if ap.SSID != "user-wifi" || ap.Band != w[0] || ap.AX10Radio != w[1] || ap.Ifname != w[2] ||
			ap.VID != 20 || ap.Security != "wpa2-psk" || !ap.HasPSK || ap.BridgeName != "br0.20" {
			t.Errorf("VAP %s = %+v (want band %s radio %s ifname %s)", ap.Devname, ap, w[0], w[1], w[2])
		}
		if ap.Band == "5g" {
			five = ap
		}
	}

	// strategy-B hostapd.conf for the 5 GHz VAP.
	conf := p.HostapdConf(five)
	for _, must := range []string{
		"driver=nl80211", "interface=wl0.1", "bridge=br0.20", "hw_mode=a",
		"ssid=user-wifi", "wpa=2", "wpa_key_mgmt=WPA-PSK", "wpa_pairwise=CCMP", "country_code=US",
	} {
		if !strings.Contains(conf, must+"\n") {
			t.Errorf("hostapd.conf missing %q", must)
		}
	}
	if !strings.Contains(conf, "wpa_passphrase=") {
		t.Error("hostapd.conf missing wpa_passphrase line")
	}
	if strings.Contains(redact(conf), "testpass123") {
		t.Error("redacted conf still leaks the PSK")
	}

	t.Log("\n" + p.Dump())
	t.Log("\n--- sample hostapd.conf (5 GHz, redacted) ---\n" + redact(conf))
}
