package dashsock

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Amphoze/supapace/internal/dashcfg"
	"github.com/Amphoze/supapace/internal/dashtok"
)

// Every purpose the assertion may carry, on both key-bearing routes, for each
// role: the service key only for an owner or a developer under reveal; a
// password set only by an owner under dbpass. Nothing else reaches the
// capability.
func TestParity_PurposeRoleRouteMatrix(t *testing.T) {
	d := newDBRig(t)
	purposes := []string{"", "reveal", "token", "test", "dbpass",
		dashtok.MCPPurposePrefix + "0123456789abcdef", dashtok.MCPReadOnlyPurposePrefix + "0123456789abcdef"}
	subs := map[string]string{dashcfg.RoleOwner: "owner-1", dashcfg.RoleDeveloper: "dev-1", dashcfg.RoleReadOnly: "ro-1"}
	sets := 0
	for role, sub := range subs {
		for _, purpose := range purposes {
			_, _, mcp := dashtok.MCPPurpose(purpose)
			name := role + " " + purpose
			tok := d.assertion(refA, sub, role, purpose)

			st, b := d.call("/v1/keys", tok)
			has := strings.Contains(string(b), "service_role_key") || strings.Contains(string(b), svcTok)
			switch {
			case mcp:
				if st == 200 && has {
					t.Errorf("%s keys: the service key under an MCP purpose: %s", name, b)
				}
			case st != 200:
				t.Errorf("%s keys: %d %s", name, st, b)
			case has != ((role == dashcfg.RoleOwner || role == dashcfg.RoleDeveloper) && purpose == "reveal"):
				t.Errorf("%s keys: service key present %v: %s", name, has, b)
			}

			st, b = d.post(tok, pwBody(goodPW))
			switch {
			case role == dashcfg.RoleOwner && purpose == "dbpass":
				sets++
				if st != 202 {
					t.Errorf("%s db-password: %d %s", name, st, b)
				}
			case st == 202 || st/100 != 4:
				t.Errorf("%s db-password: %d %s", name, st, b)
			}
			if strings.Contains(string(b), goodPW) {
				t.Errorf("%s: the answer holds the password", name)
			}
		}
	}
	if len(d.db.calls) != sets || sets != 1 {
		t.Fatalf("%d calls reached the capability, want %d: %q", len(d.db.calls), sets, d.db.calls)
	}
}

// The stored role is read on every request: an assertion minted while the
// member was an owner or a developer is worth nothing once the role changed
// or the member was removed. Nothing reaches the capability; no service key
// is released.
func TestParity_StoredRoleChangedUnderAValidAssertion(t *testing.T) {
	d := newDBRig(t)
	set := func(sub, role string) {
		d.f.mu.Lock()
		defer d.f.mu.Unlock()
		k := [3]string{refA, iss, sub}
		if role == "" {
			delete(d.f.members, k)
		} else {
			d.f.members[k] = role
		}
	}
	ownerPass := d.assertion(refA, "owner-1", dashcfg.RoleOwner, "dbpass")
	ownerReveal := d.assertion(refA, "owner-1", dashcfg.RoleOwner, "reveal")
	devReveal := d.assertion(refA, "dev-1", dashcfg.RoleDeveloper, "reveal")

	for _, role := range []string{dashcfg.RoleDeveloper, dashcfg.RoleReadOnly, ""} {
		set("owner-1", role)
		st, b := d.post(ownerPass, pwBody(goodPW))
		wantRefusal(t, st, b, 403, "not_a_member")
		st, b = d.call("/v1/keys", ownerReveal)
		wantRefusal(t, st, b, 403, "not_a_member")
	}
	for _, role := range []string{dashcfg.RoleReadOnly, ""} {
		set("dev-1", role)
		st, b := d.call("/v1/keys", devReveal)
		wantRefusal(t, st, b, 403, "not_a_member")
	}
	// A developer raised to owner holds a developer's assertion: refused too.
	set("dev-1", dashcfg.RoleOwner)
	st, b := d.call("/v1/keys", devReveal)
	wantRefusal(t, st, b, 403, "not_a_member")
	if len(d.db.calls) != 0 {
		t.Fatalf("calls %q", d.db.calls)
	}
	// The assertion of ref A says nothing about ref B: the member's role
	// there is read, and the capability is handed ref A only.
	set("owner-1", dashcfg.RoleOwner)
	st, b = d.post(d.assertion(refB, "dev-1", dashcfg.RoleOwner, "dbpass"), pwBody(goodPW))
	wantRefusal(t, st, b, 403, "not_a_member")
	if st, b := d.post(ownerPass, pwBody(goodPW)); st != 202 || len(d.db.calls) != 1 || !strings.HasPrefix(d.db.calls[0], refA+" ") {
		t.Fatalf("%d %s %q", st, b, d.db.calls)
	}
}

// JSON spellings that decode to the same object are the same request;
// spellings that decode to another are refused. A body that holds the
// password twice under escapes is refused as twice.
func TestParity_BodyEscapes(t *testing.T) {
	d := newDBRig(t)
	tok := d.assertion(refA, "owner-1", dashcfg.RoleOwner, "dbpass")
	for name, c := range map[string]struct {
		body   string
		status int
		code   string
	}{
		"escaped member name":   {`{"password":"` + goodPW + `"}`, 202, ""},
		"escaped password":      {`{"password":"Chosen-Pw!0123456-Chosen-Pw!0123456"}`, 202, ""},
		"twice, one escaped":    {`{"password":"` + goodPW + `","password":"` + goodPW + `"}`, 400, "bad_request"},
		"escaped NUL":           {`{"password":"abcdefghijkl\u0000"}`, 400, "bad_password"},
		"escaped space":         {`{"password":"abcdefghijkl "}`, 400, "bad_password"},
		"escaped DEL":           {`{"password":"abcdefghijkl\u007f"}`, 400, "bad_password"},
		"lone surrogate":        {`{"password":"abcdefghijkl\ud800"}`, 400, "bad_password"},
		"a trailing comma":      {`{"password":"` + goodPW + `",}`, 400, "bad_request"},
		"a BOM":                 {"\xef\xbb\xbf" + pwBody(goodPW), 400, "bad_request"},
		"a number of 12 digits": {`{"password":123456789012}`, 400, "bad_request"},
		"true":                  {`{"password":true}`, 400, "bad_request"},
		"null body":             {`null`, 400, "bad_request"},
		"a NUL after it":        {pwBody(goodPW) + "\x00", 400, "bad_request"},
		"garbage after it":      {pwBody(goodPW) + "x", 400, "bad_request"},
		"a comment":             {`{"password":"` + goodPW + `"}//`, 400, "bad_request"},
		"an empty member name":  {`{"":"` + goodPW + `"}`, 400, "bad_request"},
		"a trailing 0x20":       {`{"password":"` + goodPW + ` "}`, 400, "bad_password"},
		"exactly 32 printable":  {`{"password":"!#$%&'()*+,-./0123456789:;<=>?@A"}`, 202, ""},
		"31 printable":          {`{"password":"!#$%&'()*+,-./0123456789:;<=>?@"}`, 400, "bad_password"},
		"128 with escapes":      {`{"password":"` + strings.Repeat(`\"\\\/ABCDE`, 16) + `"}`, 202, ""},
		"129 with escapes":      {`{"password":"` + strings.Repeat(`\\`, 129) + `"}`, 400, "bad_password"},
	} {
		n := len(d.db.calls)
		st, b := d.post(tok, c.body)
		if c.status == 202 {
			if st != 202 || len(d.db.calls) != n+1 {
				t.Errorf("%s: %d %s", name, st, b)
			}
			continue
		}
		var m map[string]string
		if json.Unmarshal(b, &m) != nil || st != c.status || m["code"] != c.code || len(d.db.calls) != n {
			t.Errorf("%s: %d %s, want %d %s and nothing stored", name, st, b, c.status, c.code)
		}
	}
	for _, c := range d.db.calls {
		if pw := strings.SplitN(c, " ", 4)[3]; !PasswordOK(pw) {
			t.Errorf("a password outside the rule reached the capability: %q", pw)
		}
	}
}
