package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

const credRef = "abcdefghij0123456789"

// reset-password takes the login only: the platform makes the password, so
// none is on the command line; pooler-unban takes nothing.
func TestCLI_ResetPasswordAndUnbanCalls(t *testing.T) {
	c, err := parse([]string{"project", "reset-password", credRef, "--login", "postgres"})
	if err != nil || c.method != "POST" || c.path != "/v1/projects/"+credRef+"/password" || c.wait != "" ||
		c.body.(map[string]string)["login"] != "postgres" || len(c.body.(map[string]string)) != 1 {
		t.Fatalf("%+v %v", c, err)
	}
	for _, bad := range [][]string{{"project", "reset-password", credRef}, {"project", "reset-password", credRef, "--login", "postgres", "--password", "x"}} {
		if _, err := parse(bad); err == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
	if c, err := parse([]string{"project", "pooler-unban", credRef}); err != nil || c.method != "POST" || c.path != "/v1/projects/"+credRef+"/pooler-unban" || c.body != nil {
		t.Fatalf("%+v %v", c, err)
	}
}

func TestCLI_RekeyNotes(t *testing.T) {
	var w bytes.Buffer
	if rekeyNotes(&w, 202, []byte(`{"ref":"r","login":"postgres","operation_id":12}`)) != 0 || !strings.Contains(w.String(), "operation 12") ||
		!strings.Contains(w.String(), "'supapace op show 12'") {
		t.Fatalf("%q", w.String())
	}
	w.Reset()
	// A queued re-key says that the old password is still valid, and the
	// command that submits it.
	if rekeyNotes(&w, 202, []byte(`{"ref":"r","login":"postgres","queued":true}`)) != 0 || !strings.Contains(w.String(), "queued") ||
		!strings.Contains(w.String(), "old password of postgres stays valid") ||
		!strings.Contains(w.String(), "'supapace project reset-password r --login postgres'") {
		t.Fatalf("%q", w.String())
	}
	// A password kept at a member change says so, and how to end it.
	w.Reset()
	sayRekey(&w, rekeyed{Ref: "r", Login: "postgres", Kept: true})
	if !strings.Contains(w.String(), "was kept") || !strings.Contains(w.String(), "stays valid") ||
		!strings.Contains(w.String(), "reset-password r --login postgres") {
		t.Fatalf("%q", w.String())
	}
	// A member change's answer carries each of the three to the operator.
	for body, want := range map[string]string{
		`{"db_password":{"ref":"r","login":"postgres","operation_id":12}}`: "operation 12",
		`{"db_password":{"ref":"r","login":"postgres","queued":true}}`:     "stays valid",
		`{"db_password":{"ref":"r","login":"postgres","kept":true}}`:       "was kept",
		`{}`: "",
	} {
		w.Reset()
		memberNotes("member remove", "r")(&w, 200, []byte(body))
		if got := w.String(); want == "" && strings.Contains(got, "password") || !strings.Contains(got, want) {
			t.Fatalf("%s: %q", body, got)
		}
	}
	w.Reset()
	body := `{"kind":"rekey-login","state":"pending","step":"L4","result":{"settle_after":"2026-01-01T00:10:15Z","rekeyed_at":"2026-01-01T00:00:00Z"}}`
	if opNotes(&w, 200, []byte(body)) != 0 || !strings.Contains(w.String(), "until 2026-01-01T00:10:15Z") ||
		!strings.Contains(w.String(), "before 2026-01-01T00:00:00Z") {
		t.Fatalf("%q", w.String())
	}
	// Control: a re-key that ended says nothing more.
	w.Reset()
	if opNotes(&w, 200, []byte(strings.Replace(body, `"pending"`, `"done"`, 1))); w.Len() != 0 {
		t.Fatalf("%q", w.String())
	}
}

func TestCLI_KeepDbPassword(t *testing.T) {
	c, err := parse([]string{"member", "remove", credRef, "--subject", "a", "--keep-db-password"})
	if err != nil || !strings.Contains(mustJSONString(t, c.body), `"keep_db_password":true`) {
		t.Fatalf("%+v %v", c, err)
	}
	c, err = parse([]string{"member", "remove", credRef, "--subject", "a"})
	if b := mustJSONString(t, c.body); err != nil || strings.Contains(b, "keep_db_password") || strings.Contains(b, "rotate_db_password") {
		t.Fatalf("control: %+v %v", c, err)
	}
	for _, verb := range [][]string{{"member", "remove", credRef, "--subject", "a"}, {"member", "set-role", credRef, "--subject", "a", "--role", "read_only"}} {
		c, err = parse(append(verb, "--rotate-db-password"))
		if b := mustJSONString(t, c.body); err != nil || !strings.Contains(b, `"rotate_db_password":true`) || strings.Contains(b, "keep_db_password") {
			t.Fatalf("%v rotate: %+v %v", verb, c, err)
		}
		// Both: refused before anything is sent.
		var ue usageError
		if _, err = parse(append(verb, "--rotate-db-password", "--keep-db-password")); !errors.As(err, &ue) ||
			!strings.Contains(err.Error(), "--keep-db-password and --rotate-db-password exclude each other") {
			t.Fatalf("%v both: %v", verb, err)
		}
	}
}

// The answer's db_still_valid is said in place of the kept password's line.
func TestCLI_DBStillValid(t *testing.T) {
	var w strings.Builder
	sv := "the database password of the postgres login of project r, which this developer knew, stays valid: x"
	memberNotes("member remove", "r")(&w, 200, []byte(`{"db_password":{"ref":"r","login":"postgres","kept":true},"db_still_valid":"`+sv+`"}`))
	if got := w.String(); !strings.Contains(got, sv) || strings.Contains(got, "was kept") {
		t.Fatalf("%q", got)
	}
}

func mustJSONString(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
