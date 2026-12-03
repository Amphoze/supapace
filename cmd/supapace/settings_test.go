package main

import (
	"strings"
	"testing"
)

const setRef = "abcdefghij0123456789"

// project settings reads without --set and patches with it: each key lands
// at its member, lists split at commas, an empty value is null (the member
// goes back to its default), and stdout is the one last answer.
func TestCLI_SettingsKeysAndOneDocument(t *testing.T) {
	doc := `{"api":{"max_rows":5}}` + "\n"
	f := newFake(t, reply{200, doc})
	out, _, code := f.run(t, "project", "settings", setRef)
	if r := f.requests(); code != 0 || out != doc || len(r) != 1 || r[0] != (request{"GET", "/v1/projects/" + setRef + "/settings", ""}) {
		t.Fatalf("read: %d %q %+v", code, out, r)
	}

	for _, c := range []struct {
		args []string
		body string
	}{
		{[]string{"--set", "api.schemas=public,api_v1", "--set", "api.extra_search_path=extensions", "--set", "api.max_rows=500",
			"--set", "pooler.pool_size=3", "--set", "pooler.max_clients=50", "--set", "pooler.allow_list=198.51.100.7/32",
			"--set", "rate.rps=10", "--set", "rate.burst=20", "--set", "aud=app,other"},
			`{"api":{"extra_search_path":["extensions"],"max_rows":500,"schemas":["public","api_v1"]},"aud":["app","other"],` +
				`"pooler":{"allow_list":["198.51.100.7/32"],"max_clients":50,"pool_size":3},"rate":{"burst":20,"rps":10}}`},
		{[]string{"--set", "aud=", "--set", "api.max_rows=", "--set", "rate.rps="},
			`{"api":{"max_rows":null},"aud":null,"rate":{"rps":null}}`},
		{[]string{"--set", "api.max_rows=-1"}, `{"api":{"max_rows":-1}}`},
		{[]string{"--set", "backup.hour=3"}, `{"backup":{"hour":3}}`},
		{[]string{"--set", "backup.hour="}, `{"backup":{"hour":null}}`},
		{[]string{"--set", "default_role=authenticated"}, `{"default_role":"authenticated"}`},
		{[]string{"--set", "default_role=7"}, `{"default_role":"7"}`}, // text as written; the API judges it
		{[]string{"--set", "default_role=", "--set", "aud=app"}, `{"aud":["app"],"default_role":null}`},
	} {
		f := newFake(t, reply{202, accepted}, reply{200, final("done")})
		out, _, code := f.run(t, append([]string{"project", "settings", setRef, "--no-wait"}, c.args...)...)
		r := f.requests()
		if code != 0 || out != accepted || len(r) != 1 || r[0] != (request{"PATCH", "/v1/projects/" + setRef + "/settings", c.body}) {
			t.Errorf("%q: %d %q %+v", c.args, code, out, r)
		}
	}
	// Without --no-wait the operation is followed to its end; stdout is the last answer.
	f = newFake(t, reply{202, accepted}, reply{200, final("done")})
	if out, _, code := f.run(t, "project", "settings", setRef, "--set", "aud=app"); code != 0 || out != final("done") || len(f.requests()) != 2 {
		t.Fatalf("wait: %d %q %d", code, out, len(f.requests()))
	}

	for _, args := range [][]string{
		{"--set", "stopped=true"}, {"--set", "api"}, {"--set", "=1"}, {"--set", "api.max_rows=x"}, {"--set", "rate.rps=1.5"},
		{"--set", "aud=a", "--set", "aud=b"}, {"--set", "api.foo=1"}, {setRef},
		{"--set", "default_role=a", "--set", "default_role=b"}, {"--set", "default.role=a"},
	} {
		f := newFake(t, reply{202, accepted})
		if _, _, code := f.run(t, append([]string{"project", "settings", setRef}, args...)...); code != 2 || len(f.requests()) != 0 {
			t.Errorf("%q: exit %d, %d requests", args, code, len(f.requests()))
		}
	}
	if _, _, code := newFake(t, reply{200, doc}).run(t, "project", "settings"); code != 2 {
		t.Error("settings without a ref accepted")
	}
}

// stop and start post no body and follow the operation.
func TestCLI_StopStart(t *testing.T) {
	for _, verb := range []string{"stop", "start"} {
		f := newFake(t, reply{202, accepted}, reply{200, final("done")})
		out, _, code := f.run(t, "project", verb, setRef)
		r := f.requests()
		if code != 0 || out != final("done") || len(r) != 2 || r[0] != (request{"POST", "/v1/projects/" + setRef + "/" + verb, ""}) {
			t.Errorf("%s: %d %q %+v", verb, code, out, r)
		}
		f = newFake(t, reply{202, accepted})
		if out, _, code := f.run(t, "project", verb, setRef, "--no-wait"); code != 0 || out != accepted || len(f.requests()) != 1 {
			t.Errorf("%s --no-wait: %d %q", verb, code, out)
		}
		if _, _, code := newFake(t, reply{202, accepted}).run(t, "project", verb); code != 2 {
			t.Errorf("%s without a ref accepted", verb)
		}
	}
}

// The usage names every key and states what the stop leaves running.
func TestCLI_SettingsUsage(t *testing.T) {
	if u := strings.Join(strings.Fields(commandUsage("project settings")), " "); !strings.Contains(u, "It needs aud") ||
		!strings.Contains(u, "aud cannot be removed while it is set") {
		t.Errorf("the usage of default_role does not say that it needs an audience list: %s", u)
	}
	u := usageText()
	flat := strings.Join(strings.Fields(u), " ") // phrases across the wrapped lines
	for _, s := range []string{"\n  project settings REF", "api.schemas", "api.extra_search_path", "api.max_rows",
		"pooler.pool_size", "pooler.max_clients", "pooler.allow_list", "rate.rps", "rate.burst", "aud",
		"\n  project stop REF", "\n  project start REF", "cluster keeps running", "dashboard still serves",
		"no pause", "empty audience list"} {
		if !strings.Contains(u, s) && !strings.Contains(flat, s) {
			t.Errorf("usage lacks %q", s)
		}
	}
	for _, v := range []string{"project settings", "project stop", "project start"} {
		if commandUsage(v) == "" {
			t.Errorf("%s has no usage of its own", v)
		}
	}
}
