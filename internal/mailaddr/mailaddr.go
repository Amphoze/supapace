// Package mailaddr is the one form an e-mail address is kept and compared in.
// It imports nothing but the standard library, so the token code, the wake
// socket and the dashboard file share it; dashfile.Email is its exported name.
package mailaddr

import "strings"

// MaxBytes is the longest address.
const MaxBytes = 254

// Form gives the form an e-mail address is kept and compared in: ASCII letters
// lowered. ok is false unless s is 3 to MaxBytes bytes of printable ASCII
// (0x21 to 0x7e) with exactly one '@', not first and not last.
func Form(s string) (string, bool) {
	if len(s) < 3 || len(s) > MaxBytes {
		return "", false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x21 || s[i] > 0x7e {
			return "", false
		}
	}
	if at := strings.IndexByte(s, '@'); at <= 0 || at == len(s)-1 || strings.Count(s, "@") != 1 {
		return "", false
	}
	return strings.ToLower(s), true
}
