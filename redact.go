package ax10adapter

import "strings"

// RedactConf masks secret lines (wpa_passphrase / sae_password) of a
// hostapd.conf for display or logging.
func RedactConf(s string) string {
	out := make([]string, 0, strings.Count(s, "\n")+1)
	for _, ln := range strings.Split(s, "\n") {
		if i := strings.IndexByte(ln, '='); i > 0 {
			if k := ln[:i]; k == "wpa_passphrase" || k == "sae_password" {
				ln = k + "=<redacted>"
			}
		}
		out = append(out, ln)
	}
	return strings.Join(out, "\n")
}
