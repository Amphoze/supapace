package jobio

import (
	"fmt"
	"testing"
)

// A ledger job's input: its modes, read with 1 to LedgerMaxKeys keys, the
// two write probes with none. Its result: at most LedgerMaxKeys keys of at
// most LedgerMaxVersions versions each, a mode of the three.
func TestLedgerBounds(t *testing.T) {
	keys := func(n int) []string {
		out := []string{}
		for i := range n {
			out = append(out, fmt.Sprintf("nodes/n%d.enrol", i))
		}
		return out
	}
	in := func(mode string, k []string) Input {
		return Input{Kind: "ledger", Subject: "ledger", Repl: &ReplInput{Mode: mode}, LedgerKeys: k}
	}
	for _, c := range []struct {
		input Input
		ok    bool
	}{
		{in("read", keys(1)), true}, {in("read", keys(LedgerMaxKeys)), true}, {in("refused", nil), true}, {in("readonly", nil), true},
		{in("read", nil), false}, {in("read", keys(LedgerMaxKeys+1)), false}, {in("readonly", keys(1)), false},
		{in("refused", keys(1)), false}, {in("write", nil), false}, {in("read", []string{"a\nb"}), false},
	} {
		if _, err := MarshalInput(c.input); (err == nil) != c.ok {
			t.Errorf("%s %d keys: %v", c.input.Repl.Mode, len(c.input.LedgerKeys), err)
		}
	}
	versions := func(n int) []LedgerVersion {
		out := []LedgerVersion{}
		for i := range n {
			out = append(out, LedgerVersion{VersionID: fmt.Sprint("v", i), Size: 1, Body: []byte("x")})
		}
		return out
	}
	lk := func(n int) []LedgerKey {
		out := []LedgerKey{}
		for _, k := range keys(n) {
			out = append(out, LedgerKey{Key: k, Versions: versions(1)})
		}
		return out
	}
	for _, c := range []struct {
		r  LedgerResult
		ok bool
	}{
		{LedgerResult{OK: true, Mode: "read", Keys: lk(LedgerMaxKeys)}, true},
		{LedgerResult{OK: true, Mode: "read", Keys: []LedgerKey{{Key: "k", Versions: versions(LedgerMaxVersions)}}}, true},
		{LedgerResult{OK: true, Mode: "readonly", Rows: []ProbeRow{{Name: "write-refused", OK: true}}}, true},
		{LedgerResult{OK: true, Mode: "read", Keys: lk(LedgerMaxKeys + 1)}, false},
		{LedgerResult{OK: true, Mode: "read", Keys: []LedgerKey{{Key: "k", Versions: versions(LedgerMaxVersions + 1)}}}, false},
		{LedgerResult{OK: true, Mode: "read", Keys: []LedgerKey{{Key: "k", Unknown: "x", Versions: versions(1)}}}, false},
		{LedgerResult{OK: true, Mode: "other"}, false},
	} {
		b, err := MarshalResult(c.r)
		if err == nil {
			_, _, err = ParseResult("ledger", b)
		}
		if (err == nil) != c.ok {
			t.Errorf("%s %d keys: %v", c.r.Mode, len(c.r.Keys), err)
		}
	}
}
