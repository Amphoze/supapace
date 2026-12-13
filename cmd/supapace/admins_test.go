package main

import (
	"strings"
	"testing"
)

func TestCLI_DashboardAdmin(t *testing.T) {
	for _, c := range []struct {
		args []string
		want request
	}{
		{[]string{"dashboard", "admin", "add", "--subject", "alice"},
			request{"POST", "/v1/dashboard/admins", `{"subject":"alice"}`}},
		{[]string{"dashboard", "admin", "add", "--subject", "a/b?c", "--issuer", "https://id.example.test"},
			request{"POST", "/v1/dashboard/admins", `{"issuer":"https://id.example.test","subject":"a/b?c"}`}},
		{[]string{"dashboard", "admin", "remove", "--subject", "alice"},
			request{"POST", "/v1/dashboard/admins/remove", `{"subject":"alice"}`}},
		{[]string{"dashboard", "admin", "list"}, request{"GET", "/v1/dashboard/admins", ""}},
	} {
		body := `{"issuer":"https://id.example.test","subject":"alice","dashboard_generation":3}` + "\n"
		f := newFake(t, reply{200, body})
		out, _, code := f.run(t, c.args...)
		if code != 0 || out != body {
			t.Fatalf("%q: exit %d, stdout %q", c.args, code, out)
		}
		if r := f.requests(); len(r) != 1 || r[0] != c.want {
			t.Fatalf("%q: requests %+v, want %+v", c.args, r, c.want)
		}
	}
	// Committed, not in force: exit 1 and the reason on stderr.
	nif := `{"code":"not_in_force","message":"committed; not yet in force: dashboard file: disk full","issuer":"i","subject":"alice"}` + "\n"
	f := newFake(t, reply{503, nif})
	if out, stderr, code := f.run(t, "dashboard", "admin", "add", "--subject", "alice"); code != 1 || out != nif || !strings.Contains(stderr, "disk full") {
		t.Fatalf("not in force: %d %q %q", code, out, stderr)
	}
	// Usage errors: nothing is sent.
	for _, args := range [][]string{
		{"dashboard", "admin", "add"},
		{"dashboard", "admin", "add", "--subject", ""},
		{"dashboard", "admin", "add", "--subject", "a", "--issuer", ""},
		{"dashboard", "admin", "add", "--subject", "a", "extra"},
		{"dashboard", "admin", "remove"},
		{"dashboard", "admin", "list", "x"},
		{"dashboard", "admin", "list", "--subject", "a"},
		{"dashboard", "admin"},
		{"dashboard", "admin", "frob"},
	} {
		f := newFake(t, reply{200, "{}\n"})
		out, stderr, code := f.run(t, args...)
		if code != 2 || out != "" || len(f.requests()) != 0 || !strings.HasPrefix(stderr, "supapace: ") {
			t.Fatalf("%q: exit %d, stdout %q, stderr %q", args, code, out, stderr)
		}
	}
	u := usageText()
	for _, verb := range []string{"dashboard admin add", "dashboard admin remove", "dashboard admin list"} {
		if !strings.Contains(u, "\n  "+verb+" ") && !strings.Contains(u, "\n  "+verb+"\n") {
			t.Errorf("usage lacks %q", verb)
		}
		f := newFake(t, reply{200, "{}\n"})
		if out, _, code := f.run(t, append(strings.Fields(verb), "--help")...); code != 0 || !strings.HasPrefix(out, "usage:\n  "+verb) {
			t.Errorf("%s --help: %d %q", verb, code, out)
		}
	}
	f = newFake(t, reply{200, "{}\n"})
	if out, _, code := f.run(t, "dashboard", "admin", "--help"); code != 0 || !strings.Contains(out, "dashboard admin add") {
		t.Errorf("dashboard admin --help: %d %q", code, out)
	}
}
