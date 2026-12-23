package ax10adapter

import (
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

func TestApplyStepsDryRun(t *testing.T) {
	data, err := os.ReadFile("testdata/system_cfg.txt")
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	p := Compute(ParseCfg(string(data)))

	var log strings.Builder
	env := ApplyEnv{
		Run:   func(string) (string, error) { t.Fatal("dry-run must not Run"); return "", nil },
		Write: func(string, os.FileMode, []byte) error { t.Fatal("dry-run must not Write"); return nil },
		Log:   func(f string, a ...any) { fmt.Fprintf(&log, f+"\n", a...) },
	}
	if err := Apply(env, p, true); err != nil {
		t.Fatalf("dry-run apply: %v", err)
	}
	out := log.String()
	for _, want := range []string{
		"ip link add link eth0 name eth0.20 type vlan id 20",
		"brctl addbr brv20",
		"brctl addif brv20 eth0.20",
		"grep '[h]ostapd -B /tmp/wl1.1_hapd.conf'", // stop vendor per-radio, self-safe
		"WRITE /tmp/wl1_ax10.conf (mode 600)",      // one conf per radio
		"hostapd -B /tmp/wl1_ax10.conf",
		"bridge=brv20",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("apply plan missing %q\n---\n%s", want, out)
		}
	}
	if strings.Contains(out, "testpass123") {
		t.Error("PSK leaked into apply log")
	}
	if !strings.Contains(out, "wpa_passphrase=<redacted>") {
		t.Error("expected redacted passphrase in dry-run conf")
	}
}

func TestWatchdogConfirmCancelsRevert(t *testing.T) {
	rebooted := false
	w := Watchdog{
		Timeout: 5 * time.Second, Tick: time.Second,
		Confirmed: func() bool { return true },
		Sleep:     func(time.Duration) {},
		Reboot:    func() error { rebooted = true; return nil },
	}
	if rev, _ := w.Run(); rev || rebooted {
		t.Errorf("confirmed cutover must not revert (rev=%v rebooted=%v)", rev, rebooted)
	}
}

func TestWatchdogTimeoutReverts(t *testing.T) {
	rebooted := false
	w := Watchdog{
		Timeout: 3 * time.Second, Tick: time.Second,
		Confirmed: func() bool { return false },
		Sleep:     func(time.Duration) {},
		Reboot:    func() error { rebooted = true; return nil },
	}
	if rev, _ := w.Run(); !rev || !rebooted {
		t.Errorf("unconfirmed timeout must revert (rev=%v rebooted=%v)", rev, rebooted)
	}
}
