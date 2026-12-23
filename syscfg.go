// Package ax10adapter translates a UniFi controller system_cfg into the native
// configuration steps for a TP-Link Archer AX10 (Broadcom BCM6750, stock
// firmware): Broadcom vlanctl 802.1q uplink subinterfaces, software bridges,
// and brcmwifi hostapd VAPs. It is read-only and side-effect free: it only
// computes a plan; nothing here touches a device.
package ax10adapter

import (
	"sort"
	"strconv"
	"strings"
)

// Cfg is a parsed UniFi system_cfg: flat key=value.
type Cfg map[string]string

// ParseCfg parses the controller's system_cfg text (key=value lines).
func ParseCfg(text string) Cfg {
	c := Cfg{}
	for _, ln := range strings.Split(text, "\n") {
		ln = strings.TrimSpace(ln)
		if ln == "" || strings.HasPrefix(ln, "#") {
			continue
		}
		k, v, ok := strings.Cut(ln, "=")
		if !ok {
			continue
		}
		c[strings.TrimSpace(k)] = strings.TrimSpace(v)
	}
	return c
}

// indices returns the sorted numeric sub-indices under a top section, e.g.
// indices("aaa") -> ["1","2"] for aaa.1.* / aaa.2.*.
func (c Cfg) indices(top string) []string {
	set := map[string]bool{}
	for k := range c {
		rest, ok := strings.CutPrefix(k, top+".")
		if !ok {
			continue
		}
		n, _, _ := strings.Cut(rest, ".")
		if _, err := strconv.Atoi(n); err == nil {
			set[n] = true
		}
	}
	out := make([]string, 0, len(set))
	for n := range set {
		out = append(out, n)
	}
	sort.Slice(out, func(i, j int) bool { return atoi(out[i]) < atoi(out[j]) })
	return out
}

func atoi(s string) int { n, _ := strconv.Atoi(s); return n }
