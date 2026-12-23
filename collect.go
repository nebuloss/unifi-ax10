package ax10adapter

import (
	"regexp"
	"strconv"
	"strings"
)

// Station is one associated Wi-Fi client (for the inform sta_table).
type Station struct {
	MAC     string
	Signal  int     // dBm
	Noise   int     // dBm
	InactMS int     // ms since last activity
	RxRate  float64 // Mbit/s
	TxRate  float64 // Mbit/s
}

// RadioState is the live state of one AP interface (one VAP on a radio).
type RadioState struct {
	Ifname     string
	SSID       string
	BSSID      string
	Mode       string
	Channel    int
	FreqMHz    int
	TxPower    int // dBm
	Encryption string
	Driver     string // iwinfo "Type" (wl = Broadcom backend; confirmed on real AX10, not nl80211)
	Stations   []Station
}

// Runner executes a device command and returns its stdout. Injectable so the
// collector is testable off-device and reusable on-device.
type Runner func(cmd string) (string, error)

var (
	reESSID = regexp.MustCompile(`ESSID:\s*"([^"]*)"`)
	reAP    = regexp.MustCompile(`Access Point:\s*([0-9A-Fa-f:]{17})`)
	reChan  = regexp.MustCompile(`Channel:\s*(\d+)\s*\(([\d.]+)\s*GHz\)`)
	reTxPow = regexp.MustCompile(`Tx-Power:\s*(-?\d+)\s*dBm`)
	reMode  = regexp.MustCompile(`Mode:\s*(\S+)`)
	reEnc   = regexp.MustCompile(`Encryption:\s*(.+)`)
	reType  = regexp.MustCompile(`Type:\s*(\S+)`)
	reStaHd = regexp.MustCompile(`^([0-9A-Fa-f:]{17})\s+(-?\d+)\s*dBm\s*/\s*(-?\d+)\s*dBm`)
	reAgo   = regexp.MustCompile(`(\d+)\s*ms ago`)
	reRX    = regexp.MustCompile(`RX:\s*([\d.]+)\s*MBit/s`)
	reTX    = regexp.MustCompile(`TX:\s*([\d.]+)\s*MBit/s`)
)

// ParseIwinfoInfo parses `iwinfo <ifname> info` output into a RadioState
// (without stations).
func ParseIwinfoInfo(ifname, out string) RadioState {
	r := RadioState{Ifname: ifname}
	if m := reESSID.FindStringSubmatch(out); m != nil {
		r.SSID = m[1]
	}
	if m := reAP.FindStringSubmatch(out); m != nil {
		r.BSSID = strings.ToUpper(m[1])
	}
	if m := reChan.FindStringSubmatch(out); m != nil {
		r.Channel = atoi(m[1])
		if f, err := strconv.ParseFloat(m[2], 64); err == nil {
			r.FreqMHz = int(f*1000 + 0.5)
		}
	}
	if m := reTxPow.FindStringSubmatch(out); m != nil {
		r.TxPower = atoi(m[1])
	}
	if m := reMode.FindStringSubmatch(out); m != nil {
		r.Mode = m[1]
	}
	if m := reEnc.FindStringSubmatch(out); m != nil {
		r.Encryption = strings.TrimSpace(m[1])
	}
	if m := reType.FindStringSubmatch(out); m != nil {
		r.Driver = m[1]
	}
	return r
}

// ParseIwinfoAssoclist parses `iwinfo <ifname> assoclist` into stations.
func ParseIwinfoAssoclist(out string) []Station {
	var sts []Station
	var cur *Station
	flush := func() {
		if cur != nil {
			sts = append(sts, *cur)
			cur = nil
		}
	}
	for _, ln := range strings.Split(out, "\n") {
		if m := reStaHd.FindStringSubmatch(ln); m != nil {
			flush()
			s := Station{MAC: strings.ToUpper(m[1]), Signal: atoi(m[2]), Noise: atoi(m[3])}
			if a := reAgo.FindStringSubmatch(ln); a != nil {
				s.InactMS = atoi(a[1])
			}
			cur = &s
			continue
		}
		if cur == nil {
			continue
		}
		if m := reRX.FindStringSubmatch(ln); m != nil {
			cur.RxRate = parseFloat(m[1])
		}
		if m := reTX.FindStringSubmatch(ln); m != nil {
			cur.TxRate = parseFloat(m[1])
		}
	}
	flush()
	return sts
}

// CollectRadio gathers one interface's live state via iwinfo (info + assoclist).
func CollectRadio(run Runner, ifname string) (RadioState, error) {
	info, err := run("iwinfo " + ifname + " info")
	if err != nil {
		return RadioState{Ifname: ifname}, err
	}
	r := ParseIwinfoInfo(ifname, info)
	if al, err := run("iwinfo " + ifname + " assoclist"); err == nil {
		r.Stations = ParseIwinfoAssoclist(al)
	}
	return r, nil
}

func parseFloat(s string) float64 { f, _ := strconv.ParseFloat(strings.TrimSpace(s), 64); return f }
