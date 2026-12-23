// Command ax10ctl is the operator CLI for the AX10 UniFi adapter: inspect the
// plan, render a VAP hostapd.conf, collect live telemetry, apply the cutover
// (with dry-run default), and drive the reboot-watchdog auto-revert. Because
// every apply change is non-persistent, a reboot is a guaranteed full revert to
// stock, so the watchdog's revert action is simply to reboot.
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"syscall"
	"time"

	a "github.com/nebuloss/unifi-ax10"
)

const (
	confirmFile = "/tmp/.ax10_cutover_ok"
	pidFile     = "/tmp/.ax10_watchdog.pid"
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
	case "apply", "revert":
		need(3)
		p := a.Compute(a.ParseCfg(readFile(os.Args[2])))
		commit := hasFlag("--commit")
		log := func(f string, v ...any) { fmt.Printf(f+"\n", v...) }
		if hasFlag("--sim") {
			runSim(os.Args[1], p, log)
			return
		}
		if !commit {
			fmt.Println("# DRY RUN — no device changes (pass --commit to execute)")
		}
		env := a.OSApplyEnv(log)
		if os.Args[1] == "apply" {
			if err := a.Apply(env, p, !commit); err != nil {
				die("%v", err)
			}
		} else {
			a.Revert(env, p, !commit)
		}
	case "watchdog":
		need(3)
		watchdog(os.Args[2])
	default:
		usage()
	}
}

func watchdog(sub string) {
	switch sub {
	case "arm":
		need(4)
		d, err := time.ParseDuration(os.Args[3])
		if err != nil {
			die("bad duration %q: %v", os.Args[3], err)
		}
		_ = os.Remove(confirmFile)
		self, err := os.Executable()
		if err != nil {
			die("%v", err)
		}
		cmd := exec.Command(self, "watchdog", "_run", strconv.Itoa(int(d.Seconds())))
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true} // detach: survive SSH close
		if dn, e := os.OpenFile(os.DevNull, os.O_RDWR, 0); e == nil {
			cmd.Stdin, cmd.Stdout, cmd.Stderr = dn, dn, dn
		}
		if err := cmd.Start(); err != nil {
			die("arm: %v", err)
		}
		_ = os.WriteFile(pidFile, []byte(strconv.Itoa(cmd.Process.Pid)), 0o644)
		_ = cmd.Process.Release()
		fmt.Printf("watchdog armed: auto-reboot in %s unless 'ax10ctl watchdog confirm' (pid %d)\n", d, cmd.Process.Pid)
	case "_run":
		need(4)
		secs, _ := strconv.Atoi(os.Args[3])
		w := a.Watchdog{
			Timeout:   time.Duration(secs) * time.Second,
			Tick:      time.Second,
			Confirmed: func() bool { _, err := os.Stat(confirmFile); return err == nil },
			Sleep:     time.Sleep,
			Reboot:    func() error { _, err := a.ExecRunner("reboot"); return err },
		}
		_, _ = w.Run()
	case "confirm":
		if err := os.WriteFile(confirmFile, []byte("ok\n"), 0o644); err != nil {
			die("confirm: %v", err)
		}
		fmt.Println("cutover confirmed — pending auto-revert cancelled")
	case "status":
		armed := "no"
		if b, err := os.ReadFile(pidFile); err == nil {
			armed = "pid " + string(b)
		}
		confirmed := "no"
		if _, err := os.Stat(confirmFile); err == nil {
			confirmed = "yes"
		}
		fmt.Printf("watchdog armed: %s  confirmed: %s\n", armed, confirmed)
	default:
		usage()
	}
}

// runSim executes apply/revert against the in-memory simulator and prints the
// resulting device state. File contents are not shown (they hold secrets);
// only paths, modes and sizes.
func runSim(op string, p a.Plan, log func(string, ...any)) {
	fmt.Println("# SIMULATION — no real device touched")
	s := a.NewSimPlatform()
	env := a.ApplyEnvFor(s, log)
	if op == "apply" {
		if err := a.Apply(env, p, false); err != nil {
			die("%v", err)
		}
	} else {
		a.Revert(env, p, false)
	}
	var files []string
	for path, f := range s.Files {
		files = append(files, fmt.Sprintf("%s (mode %o, %d bytes)", path, f.Mode, len(f.Content)))
	}
	sort.Strings(files)
	out, _ := json.MarshalIndent(map[string]any{
		"subifs":    s.Subifs,
		"bridges":   s.Bridges,
		"bridge_up": s.BridgeUp,
		"hostapd":   s.Hostapd,
		"files":     files,
	}, "", "  ")
	fmt.Printf("\n# resulting simulated state:\n%s\n", out)
}

func hasFlag(f string) bool {
	for _, x := range os.Args[2:] {
		if x == f {
			return true
		}
	}
	return false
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
	fmt.Fprintln(os.Stderr, `usage:
  ax10ctl plan <system_cfg>
  ax10ctl hostapd <system_cfg> <dev>
  ax10ctl collect <ifname...>
  ax10ctl apply  <system_cfg> [--commit] [--sim]
  ax10ctl revert <system_cfg> [--commit] [--sim]
  ax10ctl watchdog arm <dur> | confirm | status`)
	os.Exit(2)
}
