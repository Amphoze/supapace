package mailaddr

import (
	"strings"
	"testing"
)

func TestForm(t *testing.T) {
	long := strings.Repeat("a", MaxBytes-len("@x.test")) + "@x.test"
	for in, want := range map[string]string{
		"asha@example.test":       "asha@example.test",
		"Asha.K+Tag@Example.TEST": "asha.k+tag@example.test",
		"a@b":                     "a@b",
		long:                      long,
		"~!#$%&'*+/=?^_`{|}@x":    "~!#$%&'*+/=?^_`{|}@x",
	} {
		if got, ok := Form(in); !ok || got != want {
			t.Errorf("Form(%q) = %q, %v; want %q", in, got, ok, want)
		}
		if got, ok := Form(want); !ok || got != want {
			t.Errorf("Form of the form %q = %q, %v", want, got, ok)
		}
	}
	for _, in := range []string{
		"", "@", "a@", "@b", "ab", "a@@b", "a@b@c", "@ab", "ab@",
		"a b@c", "a@b ", " a@b", "a\t@b", "a@b\n", "a\x00@b", "a@b\x7f", "é@b.test",
		"a" + long,
	} {
		if got, ok := Form(in); ok || got != "" {
			t.Errorf("Form(%q) = %q, %v; want refused", in, got, ok)
		}
	}
}
