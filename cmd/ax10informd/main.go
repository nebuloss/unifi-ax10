// Command ax10informd is a UniFi device-side client: it optionally announces
// itself via UBNT L2 discovery (-broadcast), builds the inform payload and
// POSTs it to a controller (-inform), handles the adopt re-key, logs the pushed
// config as an AX10 plan, and (-dump) writes the raw system_cfg to a file. The
// daemon itself never changes the device.
package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"flag"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	a "github.com/nebuloss/unifi-ax10"
)

var dumpPath string

func parseMAC(s string) [6]byte {
	var m [6]byte
	b, _ := hex.DecodeString(strings.ReplaceAll(s, ":", ""))
	copy(m[:], b)
	return m
}

func deviceMAC(iface string) (string, error) {
	b, err := os.ReadFile("/sys/class/net/" + iface + "/address")
	return strings.TrimSpace(string(b)), err
}

func main() {
	url := flag.String("url", "http://127.0.0.1:8080/inform", "controller inform URL")
	macS := flag.String("mac", "auto", "device MAC, or 'auto' to read from -mac-iface")
	macIf := flag.String("mac-iface", "eth0", "interface for -mac=auto and -ip auto-detect")
	model := flag.String("model", "U7LT", "UniFi model code to present")
	version := flag.String("version", "6.8.2.15592", "firmware version string")
	ip := flag.String("ip", "", "device IP to report/announce (empty = first IPv4 of -mac-iface)")
	host := flag.String("hostname", "ax10", "hostname to report/announce")
	keyHex := flag.String("key", "", "authkey hex (default MD5(\"ubnt\"))")
	every := flag.Duration("every", 10*time.Second, "interval")
	dump := flag.String("dump", "", "write each pushed raw system_cfg to this file (mode 600)")
	broadcast := flag.Bool("broadcast", false, "send UBNT L2 discovery announcements (UDP 10001)")
	doInform := flag.Bool("inform", true, "send inform POSTs (set=false to only broadcast)")
	adoptPort := flag.Int("adopt-port", 22, "SSH adopt port to advertise in discovery")
	n := flag.Int("n", 0, "iterations then exit (0 = forever)")
	flag.Parse()
	dumpPath = *dump

	key := a.DefaultAuthKey[:]
	if *keyHex != "" {
		k, err := a.AuthKeyFromHex(*keyHex)
		if err != nil {
			log.Fatal(err)
		}
		key = k
	}
	macStr := *macS
	if macStr == "auto" {
		m, err := deviceMAC(*macIf)
		if err != nil || m == "" {
			log.Fatalf("mac auto: cannot read %s MAC: %v", *macIf, err)
		}
		macStr = m
		log.Printf("using device MAC %s from %s", macStr, *macIf)
	}
	mac := parseMAC(macStr)
	hw, err := net.ParseMAC(macStr)
	if err != nil {
		log.Fatalf("bad mac %q: %v", macStr, err)
	}
	ipStr := *ip
	if ipStr == "" {
		if d := a.FirstIPv4(*macIf); d != "" {
			ipStr = d
		} else {
			ipStr = "0.0.0.0"
		}
	}

	var bc *a.DiscoveryBroadcaster
	if *broadcast {
		b, err := a.NewDiscoveryBroadcaster(net.ParseIP(ipStr))
		if err != nil {
			log.Fatalf("broadcast: %v", err)
		}
		bc = b
		defer bc.Close()
		log.Printf("UBNT discovery broadcasting from %s (mac %s model %s)", ipStr, macStr, *model)
	}

	gcm := false
	adopted := false
	start := time.Now()

	for i := 0; *n == 0 || i < *n; i++ {
		if bc != nil {
			d := a.Discovery{
				MAC: hw, IP: net.ParseIP(ipStr), Hostname: *host, Model: *model,
				Version: *version, Uptime: uint32(time.Since(start).Seconds()),
				Seq: uint32(i + 1), AdoptPort: *adoptPort,
			}
			if err := bc.Send(d); err != nil {
				log.Printf("broadcast #%d error: %v", i, err)
			} else {
				log.Printf("broadcast #%d sent (seq %d, ip %s)", i, i+1, ipStr)
			}
		}
		if *doInform {
			informOnce(i, *url, macStr, *model, *version, ipStr, *host, mac, &key, &gcm, &adopted, start)
		}
		if *n == 0 || i < *n-1 {
			time.Sleep(*every)
		}
	}
}

func informOnce(i int, url, macStr, model, version, ipStr, host string, mac [6]byte,
	key *[]byte, gcm, adopted *bool, start time.Time) {
	state := 2
	if !*adopted {
		state = 1
	}
	payload := map[string]any{
		"mac": macStr, "serial": serialFromMAC(macStr),
		"model": model, "model_display": model, "display_name": model,
		"type": "uap", "version": version, "board_rev": 0,
		"ip": ipStr, "hostname": host, "inform_url": url,
		"uptime": int(time.Since(start).Seconds()), "time": time.Now().Unix(),
		"cfgversion": "0", "fw_caps": 3, "state": state,
		"default": !*adopted, "_default_key": !*adopted,
		"uplink": "eth0", "has_eth1": false,
		"if_table":    []map[string]any{{"name": "eth0", "mac": macStr, "ip": ipStr, "up": true}},
		"radio_table": defaultRadios(),
		"vap_table":   []any{},
		"selfrun_beacon": true, "isolated": false, "locating": false,
	}
	body, _ := json.Marshal(payload)
	frame, err := a.EncodeInform(mac, body, *key, *gcm)
	if err != nil {
		log.Fatal(err)
	}
	req, _ := http.NewRequest("POST", url, bytes.NewReader(frame))
	req.Header.Set("Content-Type", "application/x-binary")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		log.Printf("inform #%d post error: %v", i, err)
		return
	}
	rb, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	switch {
	case resp.StatusCode == 404:
		log.Printf("inform #%d -> 404 (pending; normal)", i)
	case resp.StatusCode == 200 && len(rb) >= 40:
		rf, derr := a.DecodeInform(rb, *key)
		if derr != nil {
			log.Printf("inform #%d -> 200 but reply decode failed: %v", i, derr)
		} else {
			*key, *gcm, *adopted = handleReply(rf.Payload, *key, *gcm, *adopted, i)
		}
	default:
		log.Printf("inform #%d -> HTTP %d (%d bytes)", i, resp.StatusCode, len(rb))
	}
}

func handleReply(payload, key []byte, gcm, adopted bool, i int) ([]byte, bool, bool) {
	var m map[string]any
	if err := json.Unmarshal(payload, &m); err != nil {
		log.Printf("inform #%d -> 200 (reply not JSON: %v)", i, err)
		return key, gcm, adopted
	}
	typ, _ := m["_type"].(string)
	log.Printf("inform #%d -> 200 reply _type=%q", i, typ)
	if mc, ok := m["mgmt_cfg"].(string); ok && mc != "" {
		kv := a.ParseCfg(mc)
		if ak := kv["authkey"]; ak != "" {
			if nk, err := a.AuthKeyFromHex(ak); err == nil && !bytesEqual(nk, key) {
				key = nk
				adopted = true
				log.Printf("  ADOPTED: switched to controller authkey (cfgversion=%s)", kv["cfgversion"])
			}
		}
		if kv["use_aes_gcm"] == "true" && !gcm {
			gcm = true
			log.Printf("  switched to AES-GCM")
		}
	}
	if sc, ok := m["system_cfg"].(string); ok && sc != "" {
		plan := a.Compute(a.ParseCfg(sc))
		log.Printf("  pushed system_cfg -> AX10 plan: %d vlan-subif, %d bridge(s), %d VAP(s)",
			len(plan.VLANSubifs), len(plan.Bridges), len(plan.WiFiAPs))
		for _, ap := range plan.WiFiAPs {
			log.Printf("    VAP %s ssid=%q %s -> %s %s bridge=%s",
				ap.Devname, ap.SSID, ap.Band, ap.Ifname, ap.Security, ap.BridgeName)
		}
		if dumpPath != "" {
			if err := os.WriteFile(dumpPath, []byte(sc), 0o600); err != nil {
				log.Printf("  dump system_cfg: %v", err)
			} else {
				log.Printf("  dumped raw system_cfg -> %s (%d bytes)", dumpPath, len(sc))
			}
		}
	}
	return key, gcm, adopted
}

// serialFromMAC derives a UniFi-style serial (12 upper-hex) from a MAC.
func serialFromMAC(mac string) string { return strings.ToUpper(strings.ReplaceAll(mac, ":", "")) }

// defaultRadios advertises a 2x2 dual-band AP (2.4 GHz ng + 5 GHz na) so the
// controller provisions WLANs; it finds "no radio" otherwise.
func defaultRadios() []map[string]any {
	return []map[string]any{
		{"name": "wifi0", "radio": "ng", "channel": "auto", "ht": "20", "min_txpower": 5, "max_txpower": 22, "nss": 2, "tx_power": "auto", "tx_power_mode": "auto", "antenna_gain": 3, "builtin_antenna": true, "builtin_ant_gain": 3},
		{"name": "wifi1", "radio": "na", "channel": "auto", "ht": "80", "min_txpower": 5, "max_txpower": 23, "nss": 2, "tx_power": "auto", "tx_power_mode": "auto", "antenna_gain": 3, "builtin_antenna": true, "builtin_ant_gain": 3},
	}
}

func bytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
