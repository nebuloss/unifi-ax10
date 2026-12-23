package ax10adapter

import (
	"fmt"
	"os"
	"strings"
)

// bridgeName is the bridge we create for a tagged VLAN. Admin/native traffic
// stays on the stock br-lan and is never touched by apply.
func bridgeName(vid int) string { return fmt.Sprintf("brv%d", vid) }

func apConfPath(ifname string) string {
	return "/tmp/" + strings.ReplaceAll(ifname, ".", "_") + "_ax10.conf"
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

// OSApplyEnv is the real on-device environment.
func OSApplyEnv(log func(string, ...any)) ApplyEnv {
	return ApplyEnv{
		Run:   ExecRunner,
		Write: func(p string, m os.FileMode, c []byte) error { return os.WriteFile(p, c, m) },
		Log:   log,
	}
}

// ApplySteps is the ordered strategy-B cutover: VLAN sub-ifs on the trunk, a
// bridge per tagged VLAN, then take over each managed VAP (stop the vendor
// hostapd, write our conf, launch our hostapd, which joins the VAP to the
// bridge). Admin/native stays on the stock br-lan.
func (p Plan) ApplySteps() []Step {
	var s []Step
	for _, v := range p.VLANSubifs {
		for _, c := range vlanctlCommands(v.Parent, v.VID, v.Name) {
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
	for _, ap := range p.WiFiAPs {
		if ap.Ifname == "" || ap.VID == 0 {
			continue // native/admin VAPs stay on the stock config
		}
		ap.BridgeName = bridgeName(ap.VID)
		conf := apConfPath(ap.Ifname)
		s = append(s,
			Step{Desc: "stop vendor hostapd on " + ap.Ifname,
				Cmd: "kill $(pgrep -f '" + ap.Ifname + "_hapd.conf') 2>/dev/null; true"},
			Step{Desc: "write hostapd conf for " + ap.Ifname, Secret: true,
				File: &FileWrite{Path: conf, Mode: 0o600, Content: p.HostapdConf(ap)}},
			Step{Desc: "launch our hostapd on " + ap.Ifname, Cmd: "hostapd -B " + conf},
		)
	}
	return s
}

// RevertSteps is a best-effort teardown of what ApplySteps added. It does NOT
// restore the vendor Wi-Fi (that needs a `wifi` reload, which hangs the mgmt
// SSH) -- a reboot is the guaranteed full revert, since every change is
// non-persistent.
func (p Plan) RevertSteps() []Step {
	var s []Step
	for _, ap := range p.WiFiAPs {
		if ap.Ifname == "" || ap.VID == 0 {
			continue
		}
		s = append(s, Step{Desc: "stop our hostapd on " + ap.Ifname,
			Cmd: "kill $(pgrep -f '" + apConfPath(ap.Ifname) + "') 2>/dev/null; true"})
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
			Cmd: "vlanctl --if-delete " + v.Name + " 2>/dev/null; true"})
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
