package ax10adapter

import (
	"os"
	"strings"
	"sync"
)

// SimFile is one simulated file write.
type SimFile struct {
	Mode    os.FileMode
	Content []byte
}

// SimPlatform is an in-memory AX10 stand-in for end-to-end tests. It records
// every command and file write, serves canned command output, and interprets
// the apply/revert command vocabulary (vlanctl, brctl, ifconfig, hostapd, kill)
// into tracked state: which VLAN sub-interfaces and bridges exist, each
// bridge's members and up/down state, and which hostapd instances run. A
// test can therefore assert the device's end state after Apply, and that
// Revert or Reboot tears it down. Reboot clears runtime state, mirroring the
// real AX10 where every change is non-persistent.
type SimPlatform struct {
	mu       sync.Mutex
	Commands []string            // every Run, in order
	Files    map[string]SimFile  // path -> last write
	Canned   map[string]string   // exact command -> stdout (e.g. iwinfo fixtures)
	Respond  func(string) string // optional fallback responder for unmatched cmds
	Fail     func(string) error  // optional: return an error for a matching cmd

	Subifs   map[string]bool            // vlan sub-if name -> exists
	Bridges  map[string]map[string]bool // bridge -> set of member ifaces
	BridgeUp map[string]bool            // bridge -> up
	Hostapd  map[string]bool            // conf path -> running
	Reboots  int
}

// NewSimPlatform returns an empty simulator.
func NewSimPlatform() *SimPlatform {
	return &SimPlatform{
		Files:    map[string]SimFile{},
		Canned:   map[string]string{},
		Subifs:   map[string]bool{},
		Bridges:  map[string]map[string]bool{},
		BridgeUp: map[string]bool{},
		Hostapd:  map[string]bool{},
	}
}

// Run records cmd, updates simulated state, and returns canned output.
func (s *SimPlatform) Run(cmd string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Commands = append(s.Commands, cmd)
	s.interpret(cmd)
	if s.Fail != nil {
		if err := s.Fail(cmd); err != nil {
			return "", err
		}
	}
	if out, ok := s.Canned[cmd]; ok {
		return out, nil
	}
	if s.Respond != nil {
		return s.Respond(cmd), nil
	}
	return "", nil
}

// WriteFile records a file write.
func (s *SimPlatform) WriteFile(path string, mode os.FileMode, content []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := make([]byte, len(content))
	copy(c, content)
	s.Files[path] = SimFile{Mode: mode, Content: c}
	return nil
}

// Reboot clears runtime state (the non-persistent revert) and counts the call.
func (s *SimPlatform) Reboot() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Reboots++
	s.Subifs = map[string]bool{}
	s.Bridges = map[string]map[string]bool{}
	s.BridgeUp = map[string]bool{}
	s.Hostapd = map[string]bool{}
	return nil
}

// interpret mutates simulated state from one command. It understands only the
// verbs ApplySteps/RevertSteps emit; anything else is recorded but inert.
func (s *SimPlatform) interpret(cmd string) {
	// A compound "kill ...; true" still carries the pattern; handle kill first.
	if strings.Contains(cmd, "pgrep -f '") {
		if pat := between(cmd, "pgrep -f '", "'"); pat != "" {
			for conf := range s.Hostapd {
				if strings.Contains(conf, pat) {
					s.Hostapd[conf] = false
				}
			}
		}
		return
	}
	f := strings.Fields(cmd)
	switch {
	case has(cmd, "vlanctl", "--if-create-name"):
		if name := tokenAfter(f, "--if-create-name", 2); name != "" { // ... <parent> <name>
			s.Subifs[name] = true
		}
	case has(cmd, "vlanctl", "--if-delete"):
		if name := tokenAfter(f, "--if-delete", 1); name != "" {
			delete(s.Subifs, name)
		}
	case has(cmd, "brctl", "addbr") && len(f) >= 3:
		if s.Bridges[f[2]] == nil {
			s.Bridges[f[2]] = map[string]bool{}
		}
	case has(cmd, "brctl", "addif") && len(f) >= 4:
		if s.Bridges[f[2]] == nil {
			s.Bridges[f[2]] = map[string]bool{}
		}
		s.Bridges[f[2]][f[3]] = true
	case has(cmd, "brctl", "delbr") && len(f) >= 3:
		delete(s.Bridges, f[2])
		delete(s.BridgeUp, f[2])
	case len(f) >= 3 && f[0] == "ifconfig":
		switch f[2] {
		case "up":
			s.BridgeUp[f[1]] = true
		case "down":
			s.BridgeUp[f[1]] = false
		}
	case len(f) >= 3 && f[0] == "hostapd" && f[1] == "-B":
		s.Hostapd[f[2]] = true
	}
}

// tokenAfter returns the token off positions after the first occurrence of
// flag in f, or "" if there is none. It tolerates trailing shell noise like
// "2>/dev/null; true" that would otherwise shift a fixed index.
func tokenAfter(f []string, flag string, off int) string {
	for i, t := range f {
		if t == flag && i+off < len(f) {
			return f[i+off]
		}
	}
	return ""
}

func has(cmd string, subs ...string) bool {
	for _, sub := range subs {
		if !strings.Contains(cmd, sub) {
			return false
		}
	}
	return true
}

func between(s, open, close string) string {
	i := strings.Index(s, open)
	if i < 0 {
		return ""
	}
	rest := s[i+len(open):]
	j := strings.Index(rest, close)
	if j < 0 {
		return ""
	}
	return rest[:j]
}
