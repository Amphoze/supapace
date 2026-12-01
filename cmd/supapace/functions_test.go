package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLI_FunctionsRequests(t *testing.T) {
	const ref = "abcdefghij0123456789"
	p := "/v1/projects/" + ref
	bundle := filepath.Join(t.TempDir(), "f.eszip")
	if err := os.WriteFile(bundle, []byte("ESZIP2.3 raw bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		args []string
		want request
	}{
		{[]string{"functions", "deploy", ref, "hello", "--bundle", bundle}, request{"PUT", p + "/functions/hello?verify_jwt=true", "ESZIP2.3 raw bytes"}},
		{[]string{"functions", "deploy", "--no-verify-jwt", ref, "hello", "--bundle", bundle}, request{"PUT", p + "/functions/hello?verify_jwt=false", "ESZIP2.3 raw bytes"}},
		{[]string{"functions", "deploy", ref, "a/b", "--bundle", bundle}, request{"PUT", p + "/functions/a%2Fb?verify_jwt=true", "ESZIP2.3 raw bytes"}},
		{[]string{"functions", "list", ref}, request{"GET", p + "/functions", ""}},
		{[]string{"functions", "delete", ref, "hello"}, request{"DELETE", p + "/functions/hello", ""}},
		{[]string{"functions", "env", "list", ref}, request{"GET", p + "/functions-env", ""}},
		{[]string{"functions", "env", "set", ref, "A=1", "B=x=y"}, request{"PUT", p + "/functions-env", `{"set":{"A":"1","B":"x=y"}}`}},
		{[]string{"functions", "env", "unset", ref, "A", "B"}, request{"PUT", p + "/functions-env", `{"unset":["A","B"]}`}},
	} {
		f := newFake(t, reply{200, `{}` + "\n"})
		f.run(t, c.args...)
		if got := f.requests(); len(got) != 1 || got[0] != c.want {
			t.Errorf("%v:\n got %+v\nwant %+v", c.args, got, c.want)
		}
	}
	for _, args := range [][]string{
		{"functions", "deploy", ref, "hello"},
		{"functions", "deploy", ref, "hello", "--bundle", filepath.Join(t.TempDir(), "missing")},
		{"functions", "env", "set", ref, "NOEQUALS"},
		{"functions", "env", "set", ref, "A=1", "A=2"},
		{"functions", "env", "set", ref},
		{"functions", "list"},
	} {
		f := newFake(t, reply{200, `{}` + "\n"})
		if _, _, code := f.run(t, args...); code == 0 || len(f.requests()) != 0 {
			t.Errorf("%v: exit %d, %d requests", args, code, len(f.requests()))
		}
	}
}

// A rotation whose functions step is owed says what that means; control: a
// done one says nothing of the functions.
func TestCLI_RotationSaysWhenTheFunctionsAreOwed(t *testing.T) {
	ref := "abcdefghij0123456789"
	for state, said := range map[string]bool{"owed": true, "owed: the project is busy": true, "done": false, "unchanged": false} {
		body := `{"ref":"` + ref + `","service_key":"rotated","rotation":{"gateway":"done","rest":"done","functions":"` + state + `"}}` + "\n"
		f := newFake(t, reply{200, body})
		_, stderr, code := f.run(t, "project", "rotate-key", ref, "--service")
		if code != 0 || strings.Contains(stderr, "functions still hold the old key") != said {
			t.Errorf("functions %q: %d %q", state, code, stderr)
		}
	}
}
