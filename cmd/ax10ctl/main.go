// Command ax10ctl exposes the AX10 UniFi adapter: turn a controller system_cfg
// into the device's native plan, render a VAP hostapd.conf, or collect live
// telemetry. This is the controller-less half of the adapter; the inform-loop
// daemon is separate. Apply is intentionally not wired here yet (it touches the
// live device and belongs behind the daemon's health-check + auto-revert).
package main

import (
	"encoding/json"
	"fmt"
	"os"

	a "github.com/nebuloss/unifi-ax10"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	switch os.Args[1] {
	case "plan":
		need(3)
		fmt.Print(a.Compute(a.ParseCfg(readFile(os.Args[2]))).Dump())
	case "hostapd":
		need(4)
		p := a.Compute(a.ParseCfg(readFile(os.Args[2])))
		dev := os.Args[3]
		for _, ap := range p.WiFiAPs {
			if ap.Devname == dev || ap.Ifname == dev {
				fmt.Println(a.RedactConf(p.HostapdConf(ap)))
				return
			}
		}
		die("no VAP matches %q", dev)
	case "collect":
		need(3)
		var radios []a.RadioState
		for _, ifn := range os.Args[2:] {
			r, err := a.CollectRadio(a.ExecRunner, ifn)
			if err != nil {
				die("collect %s: %v", ifn, err)
			}
			radios = append(radios, r)
		}
		b, _ := json.MarshalIndent(radios, "", "  ")
		fmt.Println(string(b))
	default:
		usage()
	}
}

func need(n int) {
	if len(os.Args) < n {
		usage()
	}
}
func readFile(p string) string {
	b, err := os.ReadFile(p)
	if err != nil {
		die("%v", err)
	}
	return string(b)
}
func die(f string, v ...any) { fmt.Fprintf(os.Stderr, f+"\n", v...); os.Exit(1) }
func usage() {
	fmt.Fprintln(os.Stderr, "usage: ax10ctl plan <system_cfg> | hostapd <system_cfg> <dev> | collect <ifname...>")
	os.Exit(2)
}
