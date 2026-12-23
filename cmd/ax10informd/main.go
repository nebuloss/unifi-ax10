// Command ax10informd is a UniFi inform client: it builds the device payload,
// encodes it with the ax10adapter codec, POSTs to a controller, handles the
// adopt re-key (controller authkey + AES-GCM), and logs the pushed config as
// an AX10 apply plan. Log-only: it never touches the device. The controller-
// facing half of the adapter daemon; the device-apply half is ax10adapter's
// Compute/HostapdConf/ApplyOutline, gated behind a maintenance window.
package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"flag"
	"io"
	"log"
	"net/http"
	"strings"
	"time"

	a "github.com/nebuloss/unifi-ax10"
)

func parseMAC(s string) [6]byte {
	var m [6]byte
	b, _ := hex.DecodeString(strings.ReplaceAll(s, ":", ""))
	copy(m[:], b)
	return m
}

func main() {
	url := flag.String("url", "http://127.0.0.1:8080/inform", "controller inform URL")
	macS := flag.String("mac", "02:6f:77:72:74:03", "device MAC")
	model := flag.String("model", "U7LT", "UniFi model code")
	version := flag.String("version", "6.8.2.15592", "firmware version string")
	ip := flag.String("ip", "127.0.0.1", "device IP to report")
	keyHex := flag.String("key", "", "authkey hex (default MD5(\"ubnt\"))")
	every := flag.Duration("every", 10*time.Second, "inform interval")
	n := flag.Int("n", 0, "informs then exit (0 = forever)")
	flag.Parse()

	key := a.DefaultAuthKey[:]
	if *keyHex != "" {
		k, err := a.AuthKeyFromHex(*keyHex)
		if err != nil {
			log.Fatal(err)
		}
		key = k
	}
	mac := parseMAC(*macS)
	gcm := false
	adopted := false
	start := time.Now()

	for i := 0; *n == 0 || i < *n; i++ {
		payload := map[string]any{
			"mac": *macS, "model": *model, "model_display": *model,
			"version": *version, "ip": *ip, "default": !adopted, "adopted": adopted,
			"uptime": int(time.Since(start).Seconds()), "time": time.Now().Unix(),
			"cfgversion": "", "fw_caps": 3, "hostname": "ax10",
			"serial": "F09FC2000000", "bootrom_version": "unknown",
			"required_version": "6.0.0", "board_rev": 1, "inform_url": *url, "state": 2,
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

		if resp.StatusCode == 404 {
			log.Printf("inform #%d -> 404 (pending; normal)", i)
		} else if resp.StatusCode == 200 && len(rb) >= 40 {
			rf, derr := a.DecodeInform(rb, key)
			if derr != nil {
				log.Printf("inform #%d -> 200 but reply decode failed: %v", i, derr)
			} else {
				key, gcm, adopted = handleReply(rf.Payload, key, gcm, adopted, i)
			}
		} else {
			log.Printf("inform #%d -> HTTP %d (%d bytes)", i, resp.StatusCode, len(rb))
		}
		if *n == 0 || i < *n-1 {
			time.Sleep(*every)
		}
	}
}

// handleReply processes a controller inform reply: adopt re-key (new authkey +
// AES-GCM) and config push (logged as an AX10 plan). Returns updated key/gcm/adopted.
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
