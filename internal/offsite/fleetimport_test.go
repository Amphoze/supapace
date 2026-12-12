package offsite

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"
	"testing"
)

const refA, refB = "abcdefghij0123456789", "bbcdefghij0123456789"

func importOf(t *testing.T) ImportSecrets {
	return ImportSecrets{Key: []byte(strings.Repeat("k", 32)), Source: "node-a",
		Location: ForeignLocation{Endpoint: "https://s3.example.test:9443", Region: "us-east-1", PathStyle: true, Bucket: "sp-projects", Prefix: "a"},
		Transfer: cred(t)}
}

// An import round-trips under its own KEK and ref; under another KEK, or
// another ref's name, it does not open; it never prints its secrets.
func TestSealImport_RoundTripAndRefusals(t *testing.T) {
	p, k := etcRoot(t), testKEK(t)
	if _, err := LoadImport(p, k, refA); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("none: %v", err)
	}
	s := importOf(t)
	if err := SealImport(p, k, refA, s); err != nil {
		t.Fatal(err)
	}
	got, err := LoadImport(p, k, refA)
	if err != nil || string(got.Key) != string(s.Key) || got.Location != s.Location || got.Transfer != s.Transfer || got.Source != "node-a" {
		t.Fatalf("%v", err)
	}
	if _, err := LoadImport(p, testKEK(t), refA); err == nil {
		t.Error("opened under another KEK")
	}
	// Another ref's file in this ref's place does not open.
	b, _ := os.ReadFile(p.FleetImportDir() + "/" + refA + ".sealed")
	os.WriteFile(p.FleetImportDir()+"/"+refB+".sealed", b, 0o600)
	if _, err := LoadImport(p, k, refB); err == nil {
		t.Error("another ref's import opened")
	}
	if out := fmt.Sprintf("%v %+v %#v", got, got, got); strings.Contains(out, s.Transfer.SecretKey) {
		t.Error("printed a secret")
	}
	if b, _ := os.ReadFile(p.FleetImportDir() + "/" + refA + ".sealed"); strings.Contains(string(b), s.Transfer.SecretKey) {
		t.Error("the sealed file holds the secret in clear")
	}
	for _, bad := range []string{"", "../x", "ABC"} {
		if err := SealImport(p, k, bad, s); err == nil {
			t.Errorf("ref %q sealed", bad)
		}
	}
	if err := RemoveImport(p, refA); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadImport(p, k, refA); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("after remove: %v", err)
	}
	if err := RemoveImport(p, refA); err != nil {
		t.Errorf("a second remove: %v", err)
	}
}
