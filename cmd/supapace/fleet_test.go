package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func runCLI(args ...string) (string, string, int) {
	var out, errOut bytes.Buffer
	code := run(args, client{}, &out, &errOut)
	return out.String(), errOut.String(), code
}

func TestFleet_StoreProbeUsage(t *testing.T) {
	out, errOut, code := runCLI("fleet", "store", "probe", "--help")
	if code != 0 || errOut != "" || out != "usage:\n"+commandUsage("fleet store probe") || !strings.Contains(out, "--read-keys FILE") {
		t.Errorf("help: %d %q %q", code, out, errOut)
	}
	for _, args := range [][]string{{"fleet"}, {"fleet", "store"}, {"fleet", "store", "frob"}} {
		if out, errOut, code := runCLI(args...); code != 2 || out != "" || !strings.Contains(errOut, "unknown command") || !strings.Contains(errOut, "supapace fleet move start\n") {
			t.Errorf("%q: %d %q %q", args, code, out, errOut)
		}
	}
	for _, args := range [][]string{
		{"fleet", "store", "probe"},
		{"fleet", "store", "probe", "--endpoint", "https://s3.example.test", "--bucket", "b", "--write-keys", "/nonexistent", "--read-keys", "/nonexistent"},
		{"fleet", "store", "probe", "--endpoint", "https://s3.example.test", "--bucket", "b", "--addr", "nonsense"},
		{"fleet", "store", "probe", "extra"},
	} {
		out, errOut, code := runCLI(args...)
		if code != 2 || out != "" || !strings.Contains(errOut, "fleet store probe --endpoint") {
			t.Errorf("%q: %d %q %q", args, code, out, errOut)
		}
	}
}

// A store that does not answer is refused, row by row, and nothing the
// operator handed in (a secret key) is printed.
func TestFleet_StoreProbeUnreachableIsRefused(t *testing.T) {
	dir := t.TempDir()
	w, r := filepath.Join(dir, "w.keys"), filepath.Join(dir, "r.keys")
	os.WriteFile(w, []byte("AKWRITE\nsecret-write-zzzz\n"), 0o600)
	os.WriteFile(r, []byte("AKREAD\nsecret-read-zzzz\n"), 0o600)
	out, errOut, code := runCLI("fleet", "store", "probe", "--endpoint", "https://s3.example.test:9443", "--bucket", "sp-ledger",
		"--write-keys", w, "--read-keys", r, "--addr", "127.0.0.1:1")
	var doc struct {
		OK   bool
		Rows []struct {
			Name string
			OK   bool
		}
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil || doc.OK || len(doc.Rows) != 8 {
		t.Fatalf("stdout %q: %v", out, err)
	}
	if code != 1 || !strings.Contains(errOut, `fleet: this object store cannot hold a fleet ledger: row "versioning"`) ||
		!strings.Contains(errOut, `row "create-race"`) {
		t.Errorf("%d %q", code, errOut)
	}
	if strings.Contains(out+errOut, "secret-") {
		t.Error("a secret key was printed")
	}
}
