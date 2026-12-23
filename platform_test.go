package ax10adapter

import (
	"os"
	"testing"
	"time"
)

// TestSimPlatformApplyRevertReboot drives the whole cutover against the
// simulator: translate a real controller config to a plan, apply it, and check
// the simulated device reaches the intended state; then revert and reboot and
// check it is torn down.
func TestSimPlatformApplyRevertReboot(t *testing.T) {
	raw, err := os.ReadFile("testdata/system_cfg.txt")
	if err != nil {
		t.Fatal(err)
	}
	plan := Compute(ParseCfg(string(raw)))
	if len(plan.VLANSubifs) == 0 {
		t.Fatal("fixture produced no VLAN sub-ifs; expected a tagged VLAN")
	}

	sim := NewSimPlatform()
	env := ApplyEnvFor(sim, func(string, ...any) {})
	if err := Apply(env, plan, false); err != nil {
		t.Fatalf("apply: %v", err)
	}

	for _, v := range plan.VLANSubifs {
		if !sim.Subifs[v.Name] {
			t.Errorf("sub-if %q not created", v.Name)
		}
	}
	vids := map[int]bool{}
	for _, v := range plan.VLANSubifs {
		if vids[v.VID] {
			continue
		}
		vids[v.VID] = true
		bn := bridgeName(v.VID)
		if sim.Bridges[bn] == nil {
			t.Errorf("bridge %q missing", bn)
			continue
		}
		if !sim.Bridges[bn][v.Name] {
			t.Errorf("bridge %q missing member %q", bn, v.Name)
		}
		if !sim.BridgeUp[bn] {
			t.Errorf("bridge %q not brought up", bn)
		}
	}
	managed := 0
	for _, ap := range plan.WiFiAPs {
		if ap.Ifname == "" || ap.VID == 0 {
			continue
		}
		managed++
		conf := apConfPath(ap.Ifname)
		if !sim.Hostapd[conf] {
			t.Errorf("our hostapd not running for %s", ap.Ifname)
		}
		f, ok := sim.Files[conf]
		if !ok {
			t.Errorf("hostapd conf %q not written", conf)
			continue
		}
		if f.Mode != 0o600 {
			t.Errorf("conf %q mode = %o, want 600", conf, f.Mode)
		}
		if len(f.Content) == 0 {
			t.Errorf("conf %q is empty", conf)
		}
	}
	if managed == 0 {
		t.Fatal("fixture produced no managed (tagged) VAPs")
	}

	Revert(env, plan, false)
	for _, v := range plan.VLANSubifs {
		if sim.Subifs[v.Name] {
			t.Errorf("sub-if %q survived revert", v.Name)
		}
	}
	for vid := range vids {
		if sim.Bridges[bridgeName(vid)] != nil {
			t.Errorf("bridge for vid %d survived revert", vid)
		}
	}
	for _, ap := range plan.WiFiAPs {
		if ap.Ifname == "" || ap.VID == 0 {
			continue
		}
		if sim.Hostapd[apConfPath(ap.Ifname)] {
			t.Errorf("our hostapd for %s survived revert", ap.Ifname)
		}
	}

	_ = sim.Reboot()
	if sim.Reboots != 1 || len(sim.Bridges) != 0 || len(sim.Subifs) != 0 || len(sim.Hostapd) != 0 {
		t.Errorf("reboot did not clear runtime state: reboots=%d bridges=%d subifs=%d hostapd=%d",
			sim.Reboots, len(sim.Bridges), len(sim.Subifs), len(sim.Hostapd))
	}
}

// TestWatchdogRebootsViaPlatform wires the watchdog's revert to a Platform.
func TestWatchdogRebootsViaPlatform(t *testing.T) {
	sim := NewSimPlatform()
	w := Watchdog{
		Timeout:   30 * time.Millisecond,
		Tick:      10 * time.Millisecond,
		Confirmed: func() bool { return false },
		Sleep:     func(time.Duration) {},
		Reboot:    sim.Reboot,
	}
	reverted, err := w.Run()
	if err != nil {
		t.Fatal(err)
	}
	if !reverted || sim.Reboots != 1 {
		t.Errorf("watchdog: reverted=%v reboots=%d, want true/1", reverted, sim.Reboots)
	}
}
