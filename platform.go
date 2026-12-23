package ax10adapter

import (
	"os"
	"os/exec"
)

// Platform is the complete set of side effects the agent performs on a device,
// so the same agent code can drive a real AX10 (OSPlatform) or an in-memory
// simulation (SimPlatform) for tests. Run has the Runner signature, so a
// Platform can be passed anywhere a Runner is expected (e.g. CollectRadio).
// Implementations need only be safe for one caller at a time.
type Platform interface {
	// Run executes a shell command on the device and returns combined output.
	Run(cmd string) (string, error)
	// WriteFile creates or replaces a file (e.g. a generated hostapd.conf).
	WriteFile(path string, mode os.FileMode, content []byte) error
	// Reboot restarts the device. On the AX10 every runtime change is
	// non-persistent, so a reboot is the guaranteed full revert to stock.
	Reboot() error
}

// OSPlatform is the real device: shell via /bin/sh, real files, real reboot.
type OSPlatform struct{}

// Run runs cmd on the device via /bin/sh.
func (OSPlatform) Run(cmd string) (string, error) { return ExecRunner(cmd) }

// WriteFile writes content to path at mode.
func (OSPlatform) WriteFile(path string, mode os.FileMode, content []byte) error {
	return os.WriteFile(path, content, mode)
}

// Reboot reboots the device.
func (OSPlatform) Reboot() error { return exec.Command("/bin/sh", "-c", "reboot").Run() }

// ApplyEnvFor builds an ApplyEnv backed by any Platform.
func ApplyEnvFor(p Platform, log func(string, ...any)) ApplyEnv {
	return ApplyEnv{Run: p.Run, Write: p.WriteFile, Log: log}
}

// compile-time checks
var (
	_ Platform = OSPlatform{}
	_ Platform = (*SimPlatform)(nil)
	_ Runner   = OSPlatform{}.Run
)
