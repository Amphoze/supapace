package jobio

import (
	"bytes"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/bklimit"
)

// The three same-location kinds and the off-site expire round-trip, refuse an
// unknown member, and take a failure document.
func TestParseResult_OperationKinds(t *testing.T) {
	at := time.Date(2026, 11, 30, 8, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		kind string
		v    any
	}{
		{"expire", ExpireResult{OK: true, Remaining: []string{"20261128-010000F", "20261129-010000F"}}},
		{"expire", ExpireResult{OK: true, Remaining: []string{}}},
		{"verify", VerifyResult{OK: true}},
		{"drop-spool", DropResult{OK: true, Removed: 3, First: "000000010000000000000004", Last: "000000010000000000000006", OtherEntries: 2}},
		{"offsite-expire", OffsiteExpireResult{OK: true, Complete: true, Marked: []string{"archive/s/x"}, Listed: 9,
			Unrecorded: []UnrecordedObject{{Key: "archive/s/y", Version: "v1", At: at, Size: 7}}, UnrecordedMore: 1, Unexpected: 2}},
	} {
		b, err := MarshalResult(c.v)
		if err != nil {
			t.Fatalf("%s: %v", c.kind, err)
		}
		v, fail, err := ParseResult(c.kind, b)
		if err != nil || fail != nil || !reflect.DeepEqual(v, c.v) {
			t.Errorf("%s: ParseResult(%s) = %+v, %v, %v", c.kind, b, v, fail, err)
		}
		if _, _, err := ParseResult(c.kind, bytes.Replace(b, []byte(`{"ok":true`), []byte(`{"ok":true,"surprise":1`), 1)); err == nil {
			t.Errorf("%s: unknown member accepted", c.kind)
		}
		f, _ := MarshalResult(Failure{Code: "damaged", Message: "m"})
		if _, fail, err := ParseResult(c.kind, f); err != nil || fail == nil || fail.Code != "damaged" {
			t.Errorf("%s: failure = %v, %v", c.kind, fail, err)
		}
	}
	// A verify result is ok alone: nothing the tool printed travels in it.
	if _, _, err := ParseResult("verify", []byte(`{"ok":true,"valid":true}`)); err == nil {
		t.Error("a verify result with more than ok accepted")
	}
}

func TestParseResult_NewKindsCountsBounded(t *testing.T) {
	if offsiteExpireMaxKeys != bklimit.OffsiteExpireMaxKeys || unrecordedMax != 2000 {
		t.Fatal("a count bound differs from its figure")
	}
	keys := func(n int) []string {
		k := make([]string, n)
		for i := range k {
			k[i] = "k"
		}
		return k
	}
	rows := func(n int) []UnrecordedObject {
		r := make([]UnrecordedObject, n)
		for i := range r {
			r[i] = UnrecordedObject{Key: "k"}
		}
		return r
	}
	for _, c := range []struct {
		name     string
		at, over OffsiteExpireResult
	}{
		{"marked", OffsiteExpireResult{OK: true, Marked: keys(2000)}, OffsiteExpireResult{OK: true, Marked: keys(2001)}},
		{"unrecorded", OffsiteExpireResult{OK: true, Unrecorded: rows(2000)}, OffsiteExpireResult{OK: true, Unrecorded: rows(2001)}},
	} {
		at, err := MarshalResult(c.at)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := ParseResult("offsite-expire", at); err != nil {
			t.Errorf("%s at its bound: %v", c.name, err)
		}
		over, _ := MarshalResult(c.over)
		if _, _, err := ParseResult("offsite-expire", over); err == nil {
			t.Errorf("%s above its bound accepted", c.name)
		}
	}
	// Both lists at their caps fit one result line.
	full := OffsiteExpireResult{OK: true, Marked: keys(2000), Unrecorded: rows(2000)}
	for i := range full.Marked {
		full.Marked[i] = "archive/" + strings.Repeat("s", 120)
		full.Unrecorded[i].Key = full.Marked[i]
	}
	if _, err := MarshalResult(full); err != nil {
		t.Errorf("both lists at their caps: %v", err)
	}
}

// The three job kinds that run at the same location take an input.
func TestInput_OperationKinds(t *testing.T) {
	for _, k := range []string{"expire", "verify", "drop-spool"} {
		b, err := MarshalInput(Input{Job: 1, Kind: k, Subject: "ref", Stanza: "ref-1", UID: 70000, Timelines: []uint32{1}})
		if err != nil {
			t.Fatalf("%s: %v", k, err)
		}
		if in, err := ParseInput(b); err != nil || in.Kind != k {
			t.Errorf("%s: %+v, %v", k, in, err)
		}
	}
}
