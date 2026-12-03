package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// project issuer set sends the file's key set to the project's issuer-keys
// address; the API's answer decides the exit, a not_in_force included.
func TestCLI_ProjectIssuerSet(t *testing.T) {
	jf := filepath.Join(t.TempDir(), "jwks.json")
	if err := os.WriteFile(jf, []byte(`{"keys":[{"kty":"RSA","kid":"a"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	want := request{"PUT", "/v1/projects/" + mref + "/issuer-keys", `{"jwks":{"keys":[{"kty":"RSA","kid":"a"}]}}`}
	body := `{"ref":"` + mref + `","issuer_keys":"replaced","kids":["a"],"rotation":{"gateway":"done","rest":"done"}}` + "\n"
	for _, args := range [][]string{{"project", "issuer", "set", mref, "--jwks", jf}, {"project", "issuer", "set", "--jwks", jf, mref}} {
		f := newFake(t, reply{200, body})
		out, stderr, code := f.run(t, args...)
		if r := f.requests(); code != 0 || out != body || len(r) != 1 || r[0] != want {
			t.Fatalf("%q: exit %d, stdout %q, requests %+v", args, code, out, r)
		}
		if !strings.Contains(stderr, "refused from now on") {
			t.Errorf("%q: the command does not say what it ends: %q", args, stderr)
		}
	}
	pending := `{"code":"not_in_force","message":"committed; not yet in force: issuer key set: key set: no signal","ref":"` + mref + `"}` + "\n"
	f := newFake(t, reply{503, pending})
	if out, _, code := f.run(t, "project", "issuer", "set", mref, "--jwks", jf); code != 1 || out != pending {
		t.Fatalf("not in force: exit %d, %q", code, out)
	}
	for _, args := range [][]string{
		{"project", "issuer", "set", mref}, {"project", "issuer", "set", "--jwks", jf}, {"project", "issuer", "set", mref, "x", "--jwks", jf},
		{"project", "issuer", "set", mref, "--jwks", ""}, {"project", "issuer", "show", mref}, {"project", "issuer"},
	} {
		f := newFake(t, reply{200, "{}\n"})
		if out, _, code := f.run(t, args...); code != 2 || out != "" || len(f.requests()) != 0 {
			t.Errorf("%q: exit %d, stdout %q, %d requests", args, code, out, len(f.requests()))
		}
	}
	f = newFake(t, reply{200, "{}\n"})
	if _, _, code := f.run(t, "project", "issuer", "set", mref, "--jwks", filepath.Join(t.TempDir(), "absent")); code == 0 || len(f.requests()) != 0 {
		t.Errorf("a file that is not there: exit %d", code)
	}
	u := commandUsage("project issuer set")
	for _, s := range []string{"--jwks FILE", "1 to 16 RSA signing keys", "replaces the", "is refused once the command answers", "not_in_force"} {
		if !strings.Contains(strings.Join(strings.Fields(u), " "), s) {
			t.Errorf("the usage of project issuer set does not say %q:\n%s", s, u)
		}
	}
	for _, args := range [][]string{{"project", "issuer", "--help"}, {"project", "issuer", "set", "--help"}} {
		f := newFake(t)
		if out, _, code := f.run(t, args...); code != 0 || !strings.Contains(out, "project issuer set REF --jwks FILE") || len(f.requests()) != 0 {
			t.Errorf("%q: exit %d, %q", args, code, out)
		}
	}
}
