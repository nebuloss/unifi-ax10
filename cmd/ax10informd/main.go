// Command ax10informd is a UniFi inform client: it builds the device payload,
// encodes it with the ax10adapter codec, POSTs to a controller, handles the
// adopt re-key (controller authkey + AES-GCM), logs the pushed config as an
// AX10 plan, and (with -dump) writes the raw system_cfg to a file so ax10ctl
// can apply it. The daemon itself never changes the device.
package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"flag"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	a "github.com/nebuloss/unifi-ax10"
)

var dumpPath string // -dump: where to write each pushed raw system_cfg

func parseMAC(s string) [6]byte {
	var m [6]byte
	b, _ := hex.DecodeString(strings.ReplaceAll(s, ":", ""))
	copy(m[:], b)
	return m
}

// deviceMAC reads the real MAC of an interface from sysfs (keeps it off argv).
func deviceMAC(iface string) (string, error) {
	b, err := os.ReadFile("/sys/class/net/" + iface + "/address")
	return strings.TrimSpace(string(b)), err
}

func main() {
	url := flag.String("url", "http://127.0.0.1:8080/inform", "controller inform URL")
	macS := flag.String("mac", "auto", "device MAC, or 'auto' to read from -mac-iface")
	macIf := flag.String("mac-iface", "eth0", "interface to read the MAC from when -mac=auto")
	model := flag.String("model", "U7LT", "UniFi model code to present")
	version := flag.String("version", "6.8.2.15592", "firmware version string")
	ip := flag.String("ip", "", "device IP to report (empty = read from -mac-iface's primary)")
	keyHex := flag.String("key", "", "authkey hex (default MD5(\"ubnt\"))")
	every := flag.Duration("every", 10*time.Second, "inform interval")
	dump := flag.String("dump", "", "write each pushed raw system_cfg to this file (mode 600)")
	n := flag.Int("n", 0, "informs then exit (0 = forever)")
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
		log.Printf("using device MAC from %s", *macIf)
	}
	mac := parseMAC(macStr)
	ipStr := *ip
	if ipStr == "" {
		ipStr = "0.0.0.0"
	}

	gcm := false
	adopted := false
	start := time.Now()

	for i := 0; *n == 0 || i < *n; i++ {
		payload := map[string]any{
			"mac": macStr, "model": *model, "model_display": *model,
			"version": *version, "ip": ipStr, "default": !adopted, "adopted": adopted,
			"uptime": int(time.Since(start).Seconds()), "time": time.Now().Unix(),
			"cfgversion": "", "fw_caps": 3, "hostname": "ax10",
			"bootrom_version": "unknown", "required_version": "6.0.0",
			"board_rev": 1, "inform_url": *url, "state": 2,
		}
		body, _ := json.Marshal(payload)
		frame, err := a.EncodeInform(mac, body, key, gcm)
		if err != nil {
			log.Fatal(err)
		}
		req, _ := http.NewRequest("POST", *url, bytes.NewReader(frame))
		req.Header.Set("Content-Type", "application/x-binary")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			log.Printf("inform #%d post error: %v", i, err)
			time.Sleep(*every)
			continue
		}
		rb, _ := io.ReadAll(resp.Body)
		resp.Body.Close()

		switch {
		case resp.StatusCode == 404:
			log.Printf("inform #%d -> 404 (pending; normal)", i)
		case resp.StatusCode == 200 && len(rb) >= 40:
			rf, derr := a.DecodeInform(rb, key)
			if derr != nil {
				log.Printf("inform #%d -> 200 but reply decode failed: %v", i, derr)
			} else {
				key, gcm, adopted = handleReply(rf.Payload, key, gcm, adopted, i)
			}
		default:
			log.Printf("inform #%d -> HTTP %d (%d bytes)", i, resp.StatusCode, len(rb))
		}
		if *n == 0 || i < *n-1 {
			time.Sleep(*every)
		}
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
