package pgconf

import (
	"regexp"
	"strings"
	"testing"
)

// The hand-written check of a schema list agrees with the pattern it stands
// for on every string of up to four bytes over an alphabet that holds each
// class the pattern tells apart, and on the edges of the length bound.
func TestSchemaList_AgreesWithItsPattern(t *testing.T) {
	want := regexp.MustCompile(`^[a-z_][a-z0-9_]{0,62}(, [a-z_][a-z0-9_]{0,62})*$`)
	alphabet := []byte("az_09, AZ\"'\n\t$=-.\x00\xc3")
	var walk func(prefix []byte, left int)
	n := 0
	walk = func(prefix []byte, left int) {
		s := string(prefix)
		if got := schemaList(s); got != want.MatchString(s) {
			t.Fatalf("schemaList(%q) = %v, the pattern says %v", s, got, !got)
		}
		n++
		if left == 0 {
			return
		}
		for _, b := range alphabet {
			walk(append(prefix[:len(prefix):len(prefix)], b), left-1)
		}
	}
	walk(nil, 4)
	if n < 100000 {
		t.Fatalf("only %d strings walked", n)
	}
	a63, a64 := strings.Repeat("a", 63), strings.Repeat("a", 64)
	for _, s := range []string{a63, a64, a63 + ", " + a63, a63 + ", " + a64, "a, b, c", "a,  b", " a", "a ", "a, b,", ", a", "a,b",
		"public, graphql_public", "é", "a\r", "a, 1b", "_", "_1, _2"} {
		if got := schemaList(s); got != want.MatchString(s) {
			t.Errorf("schemaList(%q) = %v, the pattern says %v", s, got, !got)
		}
	}
}
