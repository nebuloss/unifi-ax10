package ax10adapter

import "os/exec"

// ExecRunner runs a command via /bin/sh and returns combined output. Intended
// to run on the device itself; it is the default Runner for live collection.
func ExecRunner(cmd string) (string, error) {
	out, err := exec.Command("/bin/sh", "-c", cmd).CombinedOutput()
	return string(out), err
}
