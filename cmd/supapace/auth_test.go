package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The Auth settings of "service enable": plain settings from --set, secret
// ones only from a file nobody else can read, and nothing of a secret in
// anything printed.
func TestParse_ServiceEnableAuth(t *testing.T) {
	const secret = "smtp-pass-0123456789"
	dir := t.TempDir()
	sf, open, empty := filepath.Join(dir, "pass"), filepath.Join(dir, "open"), filepath.Join(dir, "empty")
	os.WriteFile(sf, []byte(secret+"\n"), 0o600)
	os.WriteFile(open, []byte(secret+"\n"), 0o644)
	os.Chmod(open, 0o644)
	os.WriteFile(empty, []byte("\n"), 0o600)

	c, err := parse([]string{"service", "enable", svcRef, "auth"})
	b, _ := json.Marshal(c.body)
	if err != nil || string(b) != `{"enabled":true}` || c.wait != "done" {
		t.Fatalf("bare enable: %s %v", b, err)
	}
	c, err = parse([]string{"service", "enable", svcRef, "auth", "--set", "SITE_URL=https://app.example.test", "--set", "DISABLE_SIGNUP=true",
		"--secret", "SMTP_PASS=" + sf, "--clear-secret", "EXTERNAL_GITHUB_SECRET"})
	b, _ = json.Marshal(c.body)
	want := `{"enabled":true,"settings":{"DISABLE_SIGNUP":"true","SITE_URL":"https://app.example.test","SMTP_PASS":"` + secret + `"},"clear_secrets":["EXTERNAL_GITHUB_SECRET"]}`
	if err != nil || c.method != "PUT" || c.path != "/v1/projects/"+svcRef+"/services/auth" || string(b) != want {
		t.Fatalf("enable with settings: %s %v\nwant %s", b, err, want)
	}
	c, err = parse([]string{"service", "disable", svcRef, "auth"})
	b, _ = json.Marshal(c.body)
	if err != nil || string(b) != `{"enabled":false}` {
		t.Fatalf("disable: %s %v", b, err)
	}

	// Nothing is built, and no secret is repeated, for: a secret on the
	// command line, a file others can read, an empty or absent file, a
	// plain setting given as a secret, a setting twice, a clear of what is
	// no secret, Auth flags on another service or on a disable.
	for _, args := range [][]string{
		{"enable", svcRef, "auth", "--set", "SMTP_PASS=" + secret},
		{"enable", svcRef, "auth", "--secret", "SMTP_PASS=" + open},
		{"enable", svcRef, "auth", "--secret", "SMTP_PASS=" + empty},
		{"enable", svcRef, "auth", "--secret", "SMTP_PASS=" + filepath.Join(dir, "absent")},
		{"enable", svcRef, "auth", "--secret", "SITE_URL=" + sf},
		{"enable", svcRef, "auth", "--secret", "SMTP_PASS"},
		{"enable", svcRef, "auth", "--set", "SITE_URL"},
		{"enable", svcRef, "auth", "--set", "SITE_URL=https://a.example.test", "--set", "SITE_URL=https://b.example.test"},
		{"enable", svcRef, "auth", "--clear-secret", "SITE_URL"},
		{"enable", svcRef, "auth", "--clear-secret", secret},
		{"enable", svcRef, "storage", "--set", "SITE_URL=https://a.example.test"},
		{"disable", svcRef, "auth", "--clear-secret", "SMTP_PASS"},
	} {
		c, err := parse(append([]string{"service"}, args...))
		if err == nil {
			b, _ := json.Marshal(c.body)
			t.Errorf("%v: built %s", args[2:], strings.ReplaceAll(string(b), secret, "(the secret)"))
			continue
		}
		if strings.Contains(err.Error(), secret) {
			t.Errorf("%v: the refusal repeats the secret", args[3:4])
		}
	}
	u := commandUsage("service enable")
	for _, s := range []string{"--set KEY=VALUE", "--secret KEY=FILE", "--clear-secret KEY", "a file others can read"} {
		if !strings.Contains(u, s) {
			t.Errorf("the usage of service enable does not say %q", s)
		}
	}
}

// The node mailer's commands: the password comes from a file nobody else
// can read and is printed nowhere.
func TestCLI_NodeSMTP(t *testing.T) {
	const secret = "node-mail-pass-0123456789"
	dir := t.TempDir()
	pf, open := filepath.Join(dir, "pass"), filepath.Join(dir, "open")
	os.WriteFile(pf, []byte(secret+"\n"), 0o600)
	os.WriteFile(open, []byte(secret+"\n"), 0o644)
	os.Chmod(open, 0o644)
	set := []string{"node", "smtp", "set", "--host", "smtp.example.test", "--port", "587", "--user", "mailer", "--from", "no-reply@example.test"}

	f := newFake(t, reply{200, `{"smtp":{"host":"smtp.example.test","port":587,"user":"mailer","from":"no-reply@example.test","sender_name":"","password":"set","updated_at":"2026-01-01T00:00:00Z"}}` + "\n"})
	out, stderr, code := f.run(t, append(append([]string{}, set...), "--password-file", pf, "--sender-name", "Example")...)
	wantBody := `{"host":"smtp.example.test","port":587,"user":"mailer","password":"` + secret + `","from":"no-reply@example.test","sender_name":"Example"}`
	if r := f.requests(); code != 0 || len(r) != 1 || r[0] != (request{"PUT", "/v1/node/smtp", wantBody}) {
		t.Fatalf("set: exit %d, %s, requests %d", code, stderr, len(r))
	}
	if strings.Contains(out+stderr, secret) {
		t.Error("set printed the password")
	}
	for _, c := range []struct {
		args []string
		want request
	}{
		{[]string{"node", "smtp", "show"}, request{"GET", "/v1/node/smtp", ""}},
		{[]string{"node", "smtp", "clear"}, request{"DELETE", "/v1/node/smtp", ""}},
	} {
		f := newFake(t, reply{200, "{}\n"})
		if _, stderr, code := f.run(t, c.args...); code != 0 || len(f.requests()) != 1 || f.requests()[0] != c.want {
			t.Errorf("%v: exit %d, %s, %+v", c.args, code, stderr, f.requests())
		}
	}
	// Nothing is sent: a member missing, a port that is neither, a password
	// file others can read, a password on the command line (no such flag).
	for _, args := range [][]string{
		set, // no password file
		append(append([]string{}, set...), "--password-file", open),
		append(append([]string{}, set...), "--password-file", filepath.Join(dir, "absent")),
		append(append([]string{}, set...), "--password", secret),
		{"node", "smtp", "set", "--host", "smtp.example.test", "--port", "25", "--user", "mailer", "--from", "no-reply@example.test", "--password-file", pf},
		{"node", "smtp", "set", "--port", "587", "--user", "mailer", "--from", "no-reply@example.test", "--password-file", pf},
		{"node", "smtp", "show", "extra"},
	} {
		f := newFake(t, reply{200, "{}\n"})
		out, stderr, code := f.run(t, args...)
		if code == 0 || len(f.requests()) != 0 || strings.Contains(out+stderr, secret) {
			t.Errorf("%v: exit %d, %d requests, or the password was printed", args[2:3], code, len(f.requests()))
		}
	}
	var ue usageError
	if _, err := parse([]string{"node", "smtp"}); !errors.As(err, &ue) {
		t.Errorf("node smtp alone: %v", err)
	}
	for _, s := range []string{"--password-file FILE", "--port 465|587", "never its password"} {
		if !strings.Contains(usageText(), s) {
			t.Errorf("the usage does not say %q", s)
		}
	}
}
