package main

import (
	"strings"
	"testing"
)

// Members and admins by e-mail: the requests, the result words on stderr,
// the readable lists, and the usage errors that send nothing.
func TestCLI_ByEmail(t *testing.T) {
	p := "/v1/projects/" + mref
	for _, c := range []struct {
		args []string
		want request
	}{
		{[]string{"member", "add", mref, "--email", "Ana@Example.test", "--role", "developer"},
			request{"POST", p + "/members", `{"email":"Ana@Example.test","role":"developer"}`}},
		{[]string{"member", "invites", mref}, request{"GET", p + "/invites", ""}},
		{[]string{"member", "uninvite", mref, "--email", "ana@example.test"},
			request{"POST", p + "/invites/remove", `{"email":"ana@example.test"}`}},
		{[]string{"dashboard", "admin", "add", "--email", "ana@example.test"},
			request{"POST", "/v1/dashboard/admins", `{"email":"ana@example.test"}`}},
	} {
		body := `{"ok":"whatever"}` + "\n"
		f := newFake(t, reply{200, body})
		out, _, code := f.run(t, c.args...)
		if code != 0 || out != body {
			t.Fatalf("%q: exit %d, stdout %q", c.args, code, out)
		}
		if r := f.requests(); len(r) != 1 || r[0] != c.want {
			t.Fatalf("%q: requests %+v, want %+v", c.args, r, c.want)
		}
	}
	for result, want := range map[string]string{
		"invited":   "supapace: invited: ana@example.test has not signed in to the dashboard yet",
		"granted":   "supapace: granted: ana@example.test",
		"changed":   "supapace: changed: ana@example.test",
		"unchanged": "supapace: unchanged: ana@example.test",
	} {
		body := `{"ref":"` + mref + `","issuer":"https://id.example.test","email":"ana@example.test","role":"owner","result":"` + result + `"}` + "\n"
		f := newFake(t, reply{200, body})
		out, stderr, code := f.run(t, "member", "add", mref, "--email", "ana@example.test", "--role", "owner")
		if code != 0 || out != body || !strings.HasPrefix(stderr, want) {
			t.Fatalf("%s: %d %q", result, code, stderr)
		}
		if result == "invited" && (!strings.Contains(stderr, "No mail is sent") || !strings.Contains(stderr, "7 days") || strings.Contains(stderr, "note: ")) {
			t.Fatalf("invited: %q", stderr)
		}
	}
	list := `{"ref":"` + mref + `","members":[{"issuer":"i","subject":"alice","role":"owner","added_at":"2026-11-19T10:00:00Z","email":"ana@example.test"},` +
		`{"issuer":"i","subject":"bob","role":"read_only","added_at":"2026-11-19T11:00:00Z"}]}` + "\n"
	f := newFake(t, reply{200, list})
	if _, stderr, _ := f.run(t, "member", "list", mref); !strings.Contains(stderr, "owner      alice <ana@example.test>  (i) since") ||
		!strings.Contains(stderr, "read_only  bob  (i) since") {
		t.Fatalf("member list: %q", stderr)
	}
	inv := `{"ref":"` + mref + `","invites":[{"issuer":"i","email":"ben@example.test","role":"developer","by":"operator","created_at":"x","expires_at":"2026-12-21T10:00:00Z"}]}` + "\n"
	f = newFake(t, reply{200, inv})
	if _, stderr, code := f.run(t, "member", "invites", mref); code != 0 || !strings.Contains(stderr, "1 pending invitations") ||
		!strings.Contains(stderr, "developer  ben@example.test  until 2026-12-21T10:00:00Z, by operator") {
		t.Fatalf("member invites: %d %q", code, stderr)
	}
	f = newFake(t, reply{200, `{"ref":"` + mref + `","invites":[]}` + "\n"})
	if _, stderr, _ := f.run(t, "member", "invites", mref); !strings.Contains(stderr, "no pending invitations") {
		t.Fatalf("no invitations: %q", stderr)
	}
	f = newFake(t, reply{200, `{"ref":"` + mref + `","issuer":"i","email":"ben@example.test","result":"cancelled"}` + "\n"})
	if _, stderr, code := f.run(t, "member", "uninvite", mref, "--email", "ben@example.test"); code != 0 || !strings.Contains(stderr, "cancelled: the invitation of ben@example.test") {
		t.Fatalf("uninvite: %d %q", code, stderr)
	}
	notSigned := `{"code":"not_found","message":"nobody has signed in to the dashboard with this e-mail address yet"}` + "\n"
	f = newFake(t, reply{404, notSigned})
	if out, _, code := f.run(t, "dashboard", "admin", "add", "--email", "ben@example.test"); code != 1 || out != notSigned {
		t.Fatalf("admin add of an unknown address: %d %q", code, out)
	}
	for _, args := range [][]string{
		{"member", "add", mref, "--role", "owner"},
		{"member", "add", mref, "--subject", "a", "--email", "a@b.test", "--role", "owner"},
		{"member", "add", mref, "--email", "a@b.test"},
		{"member", "add", mref, "--email", "", "--role", "owner"},
		{"member", "invites"},
		{"member", "invites", mref, "--email", "a@b.test"},
		{"member", "uninvite", mref},
		{"member", "uninvite", mref, "--subject", "a"},
		{"dashboard", "admin", "add", "--subject", "a", "--email", "a@b.test"},
		{"dashboard", "admin", "remove", "--email", "a@b.test"},
	} {
		f := newFake(t, reply{200, "{}\n"})
		out, stderr, code := f.run(t, args...)
		if code != 2 || out != "" || len(f.requests()) != 0 || !strings.HasPrefix(stderr, "supapace: ") {
			t.Fatalf("%q: exit %d, stdout %q, stderr %q", args, code, out, stderr)
		}
	}
	u := usageText()
	for _, verb := range []string{"member invites", "member uninvite"} {
		f := newFake(t, reply{200, "{}\n"})
		if out, _, code := f.run(t, append(strings.Fields(verb), "--help")...); code != 0 || !strings.HasPrefix(out, "usage:\n  "+verb) {
			t.Errorf("%s --help: %d %q", verb, code, out)
		}
	}
	for _, s := range []string{"--email E", "No mail is", "7 days"} {
		if !strings.Contains(u, s) {
			t.Errorf("usage lacks %q", s)
		}
	}
}
