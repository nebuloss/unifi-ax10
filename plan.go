package ax10adapter

import (
	"fmt"
	"sort"
	"strings"
)

// RadioMap maps a Wi-Fi band to the AX10 uci wifi-device name. Confirmed by
// on-device recon: wl0 = 5 GHz, wl1 = 2.4 GHz.
var RadioMap = map[string]string{"2g": "wl1", "5g": "wl0"}

// AX10VAPSlots are the per-radio VAP netdev indices the AX10 pre-creates (wlN.1,
// wlN.3); wlN.2 does not exist, and the vendor's own second BSS on a radio is
// wlN.3. The Nth managed SSID on a radio is assigned AX10VAPSlots[N].
var AX10VAPSlots = []int{1, 3}

// VLANSubif is an 802.1q subinterface to create on a trunk port.
type VLANSubif struct {
	Parent   string
	VID      int
	Name     string
	Commands []string // the exact 802.1q sequence (ip link add + set up)
}

// Bridge is a software bridge and its member ports (devnames as the controller
// names them; VAP devnames are translated to AX10 ifnames in ApplyOutline).
type Bridge struct {
	Name  string
	VID   int // 0 = native/untagged; >0 = the VLAN it carries
	Ports []string
}

// WiFiAP is one hostapd VAP (one SSID on one radio).
type WiFiAP struct {
	Devname    string // UniFi VAP devname, e.g. wifi0ap0
	Phy        string // UniFi phy, e.g. wifi0
	Band       string // "2g" or "5g" (from the radio ieee_mode)
	AX10Radio  string // AX10 uci wifi-device via RadioMap (wl0/wl1)
	Ifname     string // AX10 VAP netdev we allocate, e.g. wl1.1
	BridgeName string // the bridge this VAP joins (br0.<vid> or br-lan)
	SSID       string
	Security   string // "open", "wpa2-psk", "wpa3-sae", ...
	Hidden     bool
	HasPSK     bool
	psk        string // unexported; never printed in Dump
	VID        int    // the VLAN this VAP bridge carries (0 = native)
}

// Plan is the full set of native steps the AX10 needs to match a system_cfg.
type Plan struct {
	VLANSubifs []VLANSubif
	Bridges    []Bridge
	WiFiAPs    []WiFiAP
	Notes      []string
	radios     map[string]radioInfo // phy -> radio detail (unexported)
}

func band(ieeeMode string) string {
	m := strings.ToLower(ieeeMode)
	switch {
	case strings.Contains(m, "ng"), strings.HasPrefix(m, "11b"), strings.HasPrefix(m, "11g"):
		return "2g"
	case strings.Contains(m, "na"), strings.Contains(m, "ac"), strings.Contains(m, "ax"),
		strings.Contains(m, "he"), strings.Contains(m, "eht"):
		return "5g"
	}
	return ""
}

func vapPhy(dev string) string {
	if i := strings.Index(dev, "ap"); i > 0 {
		return dev[:i]
	}
	return dev
}

func security(c Cfg, a string) string {
	wpa := c[a+"wpa"]
	if wpa == "" || wpa == "0" {
		return "open"
	}
	mgmt := strings.ToUpper(c[a+"wpa.key.1.mgmt"])
	switch {
	case strings.Contains(mgmt, "SAE") && wpa == "3":
		return "wpa3-sae"
	case strings.Contains(mgmt, "SAE"):
		return "wpa2/wpa3-sae"
	case wpa == "2":
		return "wpa2-psk"
	case wpa == "1":
		return "wpa-psk"
	}
	return "wpa" + wpa
}

// vlanSubifCommands returns the standard Linux 802.1q sequence to create a
// tagged VLAN subinterface on a trunk port. 8021q is built into this kernel
// (/proc/net/vlan present) and, unlike Broadcom vlanctl, leaves the base
// interface still receiving untagged frames -- so the admin/mgmt network on the
// untagged uplink is preserved. (vlanctl rules dropped unmatched untagged
// frames once any rule was added, cutting the device off its own management LAN
// -- verified live on the AX10.)
func vlanSubifCommands(parent string, vid int, name string) []string {
	return []string{
		fmt.Sprintf("ip link add link %s name %s type vlan id %d", parent, name, vid),
		fmt.Sprintf("ip link set %s up", name),
	}
}

// vidOfBridge returns the VLAN id in a bridge devname like "br0.20", or 0 for a
// native bridge (no dotted suffix).
func vidOfBridge(name string) int {
	if _, suf, ok := strings.Cut(name, "."); ok {
		return atoi(suf)
	}
	return 0
}

// Compute builds the AX10 plan from a parsed system_cfg.
func Compute(c Cfg) Plan {
	var p Plan

	for _, n := range c.indices("vlan") {
		dev := c["vlan."+n+".devname"]
		vid := atoi(c["vlan."+n+".id"])
		if dev == "" || vid == 0 {
			continue
		}
		name := fmt.Sprintf("%s.%d", dev, vid)
		p.VLANSubifs = append(p.VLANSubifs, VLANSubif{
			Parent: dev, VID: vid, Name: name, Commands: vlanSubifCommands(dev, vid, name),
		})
	}

	for _, n := range c.indices("bridge") {
		name := c["bridge."+n+".devname"]
		if name == "" {
			continue
		}
		b := Bridge{Name: name, VID: vidOfBridge(name)}
		for _, pn := range c.indices("bridge." + n + ".port") {
			if d := c["bridge."+n+".port."+pn+".devname"]; d != "" {
				b.Ports = append(b.Ports, d)
			}
		}
		p.Bridges = append(p.Bridges, b)
	}

	// radios: phy -> {band, channel, country}; and VAP devname -> phy. A
	// madwifi-style controller config names VAPs ath0/ath1/... and links each to
	// its radio via radio.N.devname + radio.N.virtual.M.devname (there is no phy
	// prefix to parse out of the devname).
	p.radios = map[string]radioInfo{}
	vapToPhy := map[string]string{}
	for _, n := range c.indices("radio") {
		phy := c["radio."+n+".phyname"]
		if phy == "" {
			continue
		}
		cc := c["radio."+n+".countrycode"]
		if cc == "" {
			cc = c["radio.countrycode"]
		}
		p.radios[phy] = radioInfo{band: band(c["radio."+n+".ieee_mode"]), channel: c["radio."+n+".channel"], country: cc}
		if d := c["radio."+n+".devname"]; d != "" {
			vapToPhy[d] = phy
		}
		for _, vn := range c.indices("radio." + n + ".virtual") {
			if d := c["radio."+n+".virtual."+vn+".devname"]; d != "" {
				vapToPhy[d] = phy
			}
		}
	}

	// devname -> VLAN of the bridge that enslaves it (0 = native)
	portVID := map[string]int{}
	for _, b := range p.Bridges {
		for _, port := range b.Ports {
			portVID[port] = b.VID
		}
	}

	for _, n := range c.indices("aaa") {
		a := "aaa." + n + "."
		dev, ssid := c[a+"devname"], c[a+"ssid"]
		if dev == "" || ssid == "" {
			continue
		}
		phy := vapToPhy[dev]
		if phy == "" {
			phy = vapPhy(dev) // fallback: a wifiNap0-style devname carries the phy
		}
		bnd := p.radios[phy].band
		vid := portVID[dev]
		if v := vidOfBridge(c[a+"br.devname"]); v > 0 {
			vid = v // the controller states the VAP's bridge explicitly
		}
		ap := WiFiAP{
			Devname: dev, Phy: phy, Band: bnd, AX10Radio: RadioMap[bnd],
			SSID: ssid, Security: security(c, a), VID: vid,
			Hidden: c[a+"hide_ssid"] == "true",
		}
		if k := c[a+"wpa.psk"]; k != "" {
			ap.HasPSK, ap.psk = true, k
		}
		if ap.AX10Radio == "" {
			p.Notes = append(p.Notes, fmt.Sprintf("aaa.%s (%q): band %q has no AX10 radio in RadioMap", n, ssid, bnd))
		}
		p.WiFiAPs = append(p.WiFiAPs, ap)
	}
	sort.SliceStable(p.WiFiAPs, func(i, j int) bool { return p.WiFiAPs[i].Devname < p.WiFiAPs[j].Devname })

	// allocate an AX10 VAP netdev + bridge per managed SSID. The AX10 pre-creates
	// only wlN.1 and wlN.3 per radio (recon: wl0/wl0.1/wl0.3, wl1/wl1.1/wl1.3),
	// and the vendor's own second BSS on a radio is wlN.3 -- so map the Nth VAP
	// on a radio to AX10VAPSlots[N], never the non-existent wlN.2.
	slot := map[string]int{}
	for i := range p.WiFiAPs {
		ap := &p.WiFiAPs[i]
		if ap.AX10Radio == "" {
			continue
		}
		n := slot[ap.AX10Radio]
		slot[ap.AX10Radio]++
		if n >= len(AX10VAPSlots) {
			p.Notes = append(p.Notes, fmt.Sprintf("radio %s: %d VAPs exceeds pre-created netdevs %v; extra VAP needs a new brcm BSS", ap.AX10Radio, n+1, AX10VAPSlots))
			continue
		}
		ap.Ifname = fmt.Sprintf("%s.%d", ap.AX10Radio, AX10VAPSlots[n])
		if ap.VID > 0 {
			ap.BridgeName = fmt.Sprintf("br0.%d", ap.VID)
		} else {
			ap.BridgeName = "br-lan"
		}
	}

	p.Notes = append(p.Notes,
		"strategy B: adapter owns hostapd + bridges; vendor WiFi disabled on managed radios",
		"one hostapd per radio: primary VAP as interface=, extra VAPs as bss= children (vendor pattern)",
		"channel=auto -> defaulted in hostapd.conf; ACS on brcm/nl80211 to verify",
	)
	return p
}

// ApplyOutline is the ordered, human-readable strategy-B apply sequence. VAP
// member names are translated from the controller devnames to AX10 ifnames.
// It names the hostapd.conf files but never inlines the PSK.
func (p Plan) ApplyOutline() []string {
	var s []string
	for _, v := range p.VLANSubifs {
		s = append(s, v.Commands...)
	}
	made := map[int]bool{}
	for _, v := range p.VLANSubifs {
		if made[v.VID] {
			continue
		}
		made[v.VID] = true
		bn := bridgeName(v.VID)
		s = append(s,
			fmt.Sprintf("brctl addbr %s", bn),
			fmt.Sprintf("brctl addif %s %s   # tagged uplink", bn, v.Name),
			fmt.Sprintf("ifconfig %s up", bn),
		)
	}
	radios := p.ManagedRadios()
	for _, radio := range sortedRadios(radios) {
		var parts []string
		for _, ap := range radios[radio] {
			parts = append(parts, fmt.Sprintf("%s->%s(vlan %d)", ap.Ifname, bridgeName(ap.VID), ap.VID))
		}
		s = append(s,
			fmt.Sprintf("stop vendor hostapd for %s (%s)", radio, vendorPrimaryConf(radio)),
			fmt.Sprintf("write %s (mode 600): %s", radioConfPath(radio), strings.Join(parts, ", ")),
			fmt.Sprintf("hostapd -B %s   # each VAP joins its VLAN bridge via hostapd bridge=", radioConfPath(radio)),
		)
		aps := radios[radio]
		for i := 1; i < len(aps); i++ {
			s = append(s, fmt.Sprintf("wl -i %s bss up   # extra bss= child defaults down on brcm", aps[i].Ifname))
		}
	}
	return s
}

// Dump renders the plan for humans. It never prints the PSK value.
func (p Plan) Dump() string {
	var b strings.Builder
	b.WriteString("VLAN subinterfaces (802.1q):\n")
	for _, s := range p.VLANSubifs {
		fmt.Fprintf(&b, "  %s  (vid %d on %s)\n", s.Name, s.VID, s.Parent)
		for _, c := range s.Commands {
			fmt.Fprintf(&b, "      %s\n", c)
		}
	}
	b.WriteString("Bridges:\n")
	for _, br := range p.Bridges {
		tag := "native"
		if br.VID > 0 {
			tag = fmt.Sprintf("vlan %d", br.VID)
		}
		fmt.Fprintf(&b, "  %-8s [%-7s] <- %s\n", br.Name, tag, strings.Join(br.Ports, ", "))
	}
	b.WriteString("Wi-Fi VAPs:\n")
	for _, ap := range p.WiFiAPs {
		psk := "-"
		if ap.HasPSK {
			psk = "(set)"
		}
		fmt.Fprintf(&b, "  %-9s ssid=%-12q %-3s -> %-6s (%-3s)  %-10s psk=%-5s bridge=%s\n",
			ap.Devname, ap.SSID, ap.Band, ap.Ifname, ap.AX10Radio, ap.Security, psk, ap.BridgeName)
	}
	b.WriteString("Apply outline (strategy B):\n")
	for _, step := range p.ApplyOutline() {
		fmt.Fprintf(&b, "  %s\n", step)
	}
	b.WriteString("Notes:\n")
	for _, n := range p.Notes {
		fmt.Fprintf(&b, "  - %s\n", n)
	}
	return b.String()
}
