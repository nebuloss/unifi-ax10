package ax10adapter

import "time"

// Watchdog reverts the device unless the cutover is confirmed in time. Because
// every apply change is non-persistent, a reboot is a guaranteed full revert to
// stock, so the revert action is simply to reboot. Fields are injectable for
// testing; the CLI wires the real device.
type Watchdog struct {
	Timeout   time.Duration
	Tick      time.Duration
	Confirmed func() bool
	Sleep     func(time.Duration)
	Reboot    func() error
}

// Run blocks until the timeout, checking for confirmation each tick. If
// confirmed it returns (false, nil); if the timeout elapses unconfirmed it
// reboots and returns (true, reboot-error).
func (w Watchdog) Run() (reverted bool, err error) {
	tick := w.Tick
	if tick <= 0 {
		tick = time.Second
	}
	for waited := time.Duration(0); waited < w.Timeout; waited += tick {
		if w.Confirmed() {
			return false, nil
		}
		w.Sleep(tick)
	}
	if w.Confirmed() {
		return false, nil
	}
	return true, w.Reboot()
}
