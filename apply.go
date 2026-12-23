package ax10adapter

import (
	"fmt"
	"os"
	"sort"
	"strings"
)

// bridgeName is the bridge we create for a tagged VLAN. Admin/native traffic
// stays on the stock br-lan and is never touched by apply.
func bridgeName(vid int) string { return fmt.Sprintf("brv%d", vid) }

// radioConfPath is where we write our hostapd.conf for a whole radio (wl0/wl1);
// the vendor runs one hostapd per radio, so we do too.
func radioConfPath(radio string) string { return "/tmp/" + radio + "_ax10.conf" }

// vendorPrimaryConf is the stock hostapd.conf for a radio's primary VAP. The
// vendor's hostapd runs off this file (with bss= children); stopping it frees
// the radio, and relaunching it restores the stock Wi-Fi without a reboot.
func vendorPrimaryConf(radio string) string { return "/tmp/" + radio + ".1_hapd.conf" }

// killHostapd stops the hostapd started from confPath. The [h] in the pattern
// stops grep -- and the apply shell, whose own command line contains this
// pattern -- from matching themselves, so only the real hostapd is signalled.
func killHostapd(confPath string) string {
	return "kill $(ps w | grep '[h]ostapd -B " + confPath + "' | awk '{print $1}') 2>/dev/null; true"
}

// sortedRadios returns the radio keys in a stable order.
func sortedRadios(m map[string][]WiFiAP) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}

// Step is one apply/revert action; exactly one of Cmd or File is set.
type Step struct {
	Desc   string
	Cmd    string
	File   *FileWrite
	Secret bool // content holds a secret -> redact when logging
}

// FileWrite is a file an apply step creates.
type FileWrite struct {
	Path    string
	Mode    os.FileMode
	Content string
}

// ApplyEnv abstracts apply's side effects so it is testable and supports
// dry-run. OSApplyEnv wires the real device.
type ApplyEnv struct {
	Run   Runner
	Write func(path string, mode os.FileMode, content []byte) error
	Log   func(format string, args ...any)
}

// OSApplyEnv is the real on-device environment (backed by OSPlatform).
func OSApplyEnv(log func(string, ...any)) ApplyEnv { return ApplyEnvFor(OSPlatform{}, log) }

// ApplySteps is the ordered strategy-B cutover: VLAN sub-ifs on the trunk, a
// bridge per tagged VLAN, then take over each managed RADIO -- stop the vendor
// hostapd for that radio, write our one-hostapd-per-radio conf (primary VAP +
// bss= children, each bridged to its VLAN), launch our hostapd. The vendor runs
// one hostapd per radio with bss= children, so running a separate hostapd per
// VAP on a shared radio would not match the hardware; we mirror the vendor.
// Admin/native stays on the stock br-lan.
func (p Plan) ApplySteps() []Step {
	var s []Step
	for _, v := range p.VLANSubifs {
		for _, c := range v.Commands {
			s = append(s, Step{Desc: "vlan " + v.Name, Cmd: c})
		}
	}
	made := map[int]bool{}
	for _, v := range p.VLANSubifs {
		if made[v.VID] {
			continue
		}
		made[v.VID] = true
		bn := bridgeName(v.VID)
		s = append(s,
			Step{Desc: "create bridge " + bn, Cmd: "brctl addbr " + bn + " 2>/dev/null; true"},
			Step{Desc: "add uplink " + v.Name + " to " + bn, Cmd: "brctl addif " + bn + " " + v.Name},
			Step{Desc: "bring up " + bn, Cmd: "ifconfig " + bn + " up"},
		)
	}
	radios := p.ManagedRadios()
	for _, radio := range sortedRadios(radios) {
		aps := radios[radio]
		ifs := make([]string, len(aps))
		for i := range aps {
			aps[i].BridgeName = bridgeName(aps[i].VID) // our VLAN bridge per VAP
			ifs[i] = aps[i].Ifname
		}
		conf := radioConfPath(radio)
		s = append(s,
			Step{Desc: "stop vendor hostapd on " + radio + " (" + strings.Join(ifs, ",") + ")",
				Cmd: killHostapd(vendorPrimaryConf(radio))},
			Step{Desc: "write hostapd conf for " + radio, Secret: true,
				File: &FileWrite{Path: conf, Mode: 0o600, Content: p.HostapdRadioConf(aps)}},
			Step{Desc: "launch our hostapd on " + radio, Cmd: "hostapd -B " + conf},
		)
		// hostapd brings up the primary (interface=) BSS, but Broadcom leaves the
		// extra bss= children (wlN.3, the idle OneMesh BSS) down -- nudge them up.
		// Verified live on the AX10: wl1.3 stayed down until `wl -i wl1.3 bss up`.
		for i := 1; i < len(aps); i++ {
			s = append(s, Step{Desc: "bring up extra BSS " + aps[i].Ifname,
				Cmd: "wl -i " + aps[i].Ifname + " bss up"})
		}
	}
	return s
}

// RevertSteps is a best-effort graceful teardown of what ApplySteps added: stop
// our hostapd per radio and relaunch the vendor hostapd (which restores the
// stock Wi-Fi onto br-lan without a reboot, since its conf file is still in
// /tmp), then drop our VLAN bridges and sub-ifs. A reboot remains the
// guaranteed full revert, since every change is non-persistent.
func (p Plan) RevertSteps() []Step {
	var s []Step
	radios := p.ManagedRadios()
	for _, radio := range sortedRadios(radios) {
		aps := radios[radio]
		s = append(s,
			Step{Desc: "stop our hostapd on " + radio, Cmd: killHostapd(radioConfPath(radio))},
			Step{Desc: "restore vendor hostapd on " + radio,
				Cmd: "hostapd -B " + vendorPrimaryConf(radio) + " 2>/dev/null; true"},
		)
		// return the extra bss= children to their stock-idle (down) state
		for i := 1; i < len(aps); i++ {
			s = append(s, Step{Desc: "down extra BSS " + aps[i].Ifname,
				Cmd: "wl -i " + aps[i].Ifname + " bss down 2>/dev/null; true"})
		}
	}
	made := map[int]bool{}
	for _, v := range p.VLANSubifs {
		if made[v.VID] {
			continue
		}
		made[v.VID] = true
		bn := bridgeName(v.VID)
		s = append(s,
			Step{Desc: "bring down " + bn, Cmd: "ifconfig " + bn + " down 2>/dev/null; true"},
			Step{Desc: "delete bridge " + bn, Cmd: "brctl delbr " + bn + " 2>/dev/null; true"},
		)
	}
	for _, v := range p.VLANSubifs {
		s = append(s, Step{Desc: "delete vlan " + v.Name,
			Cmd: "ip link del " + v.Name + " 2>/dev/null; true"})
	}
	return s
}

func (e ApplyEnv) do(st Step, dryRun bool) error {
	if st.File != nil {
		shown := st.File.Content
		if st.Secret {
			shown = RedactConf(shown)
		}
		if dryRun {
			e.Log("WRITE %s (mode %o) # %s\n%s", st.File.Path, st.File.Mode, st.Desc, indentLines(shown))
			return nil
		}
		e.Log("WRITE %s (mode %o) # %s", st.File.Path, st.File.Mode, st.Desc)
		return e.Write(st.File.Path, st.File.Mode, []byte(st.File.Content))
	}
	e.Log("CMD  %s  # %s", st.Cmd, st.Desc)
	if dryRun {
		return nil
	}
	out, err := e.Run(st.Cmd)
	if t := strings.TrimSpace(out); t != "" {
		e.Log("     -> %s", t)
	}
	return err
}

// Apply runs the cutover. On any step error it reverts the steps done so far
// (best effort) and returns the error. dryRun logs the plan without touching
// the device.
func Apply(e ApplyEnv, p Plan, dryRun bool) error {
	for i, st := range p.ApplySteps() {
		if err := e.do(st, dryRun); err != nil {
			e.Log("!! step %d (%s) failed: %v -- reverting", i+1, st.Desc, err)
			Revert(e, p, dryRun)
			return fmt.Errorf("apply failed at step %d (%s): %w", i+1, st.Desc, err)
		}
	}
	return nil
}

// Revert runs the graceful teardown (best effort).
func Revert(e ApplyEnv, p Plan, dryRun bool) {
	for _, st := range p.RevertSteps() {
		_ = e.do(st, dryRun)
	}
}

func indentLines(s string) string {
	return "    " + strings.ReplaceAll(strings.TrimRight(s, "\n"), "\n", "\n    ")
}
