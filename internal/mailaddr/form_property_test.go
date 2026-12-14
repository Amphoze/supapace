package mailaddr

import (
	"math/rand"
	"strings"
	"testing"
)

// Every byte in every position: a byte outside 0x21..0x7e is refused, '@' is
// refused where it makes a second one or stands first or last, every other
// byte is kept with only ASCII letters lowered.
func TestForm_EveryByte(t *testing.T) {
	for b := 0; b < 256; b++ {
		c := string([]byte{byte(b)})
		for _, in := range []string{c + "a@b", "a" + c + "@b", "a@" + c + "b", "a@b" + c} {
			got, ok := Form(in)
			// '@' here is always a second one.
			wantOK := b >= 0x21 && b <= 0x7e && b != '@'
			if ok != wantOK {
				t.Fatalf("Form(%q): ok %v, want %v", in, ok, wantOK)
			}
			if ok && got != strings.ToLower(in) {
				t.Fatalf("Form(%q) = %q", in, got)
			}
			if !ok && got != "" {
				t.Fatalf("Form(%q) refused but gave %q", in, got)
			}
		}
	}
}

// The lengths at the edges: 2 and 255 are refused, 3 and 254 kept.
func TestForm_Lengths(t *testing.T) {
	for n, want := range map[int]bool{0: false, 1: false, 2: false, 3: true, 4: true, MaxBytes - 1: true, MaxBytes: true, MaxBytes + 1: false, 4096: false} {
		var in string
		switch {
		case n < 2:
			in = strings.Repeat("@", n)
		case n == 2:
			in = "a@"
		default:
			in = strings.Repeat("a", n-2) + "@b"
		}
		if len(in) != n {
			t.Fatalf("control: %d bytes, want %d", len(in), n)
		}
		if _, ok := Form(in); ok != want {
			t.Errorf("%d bytes: ok %v, want %v", n, ok, want)
		}
	}
	// The '@' at every position of a 3-byte address: only the middle.
	for in, want := range map[string]bool{"@ab": false, "a@b": true, "ab@": false, "@@@": false, "a@@": false} {
		if _, ok := Form(in); ok != want {
			t.Errorf("%q: ok %v, want %v", in, ok, want)
		}
	}
}

// For random strings over the printable range, '@' and a few others: the form
// is idempotent, keeps the length, changes only upper-case letters, and a
// kept form is accepted exactly when the input is.
func TestForm_Properties(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	alphabet := []byte("aZ@.@+-_~ \x7f\x00\x80\xffAzQ")
	for i := 0; i < 200000; i++ {
		n := r.Intn(12)
		if i%1000 == 0 {
			n = 250 + r.Intn(8)
		}
		b := make([]byte, n)
		for j := range b {
			if r.Intn(3) == 0 {
				b[j] = alphabet[r.Intn(len(alphabet))]
			} else {
				b[j] = byte(0x21 + r.Intn(0x7e-0x21+1))
			}
		}
		in := string(b)
		f, ok := Form(in)
		if !ok {
			if f != "" {
				t.Fatalf("Form(%q) refused with %q", in, f)
			}
			if f2, ok2 := Form(strings.ToLower(in)); ok2 && strings.ToLower(in) == strings.ToLower(f2) && len(in) == len(f2) {
				// Lowering never makes an address of what was not one.
				t.Fatalf("Form(%q) refused, its lowering %q kept", in, f2)
			}
			continue
		}
		if len(f) != len(in) || strings.Count(f, "@") != 1 || f[0] == '@' || f[len(f)-1] == '@' {
			t.Fatalf("Form(%q) = %q", in, f)
		}
		for j := range in {
			if in[j] != f[j] && !(in[j] >= 'A' && in[j] <= 'Z' && f[j] == in[j]+32) {
				t.Fatalf("Form(%q) = %q: byte %d changed", in, f, j)
			}
		}
		if f2, ok2 := Form(f); !ok2 || f2 != f {
			t.Fatalf("Form(Form(%q)) = %q, %v; want %q", in, f2, ok2, f)
		}
	}
}
