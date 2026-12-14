package dashfile

import (
	"strconv"
	"strings"
	"testing"
)

// withProject replaces ref2's empty project with body.
func withProject(body string) string {
	return strings.Replace(good, `"`+ref2+`":{"name":"","members":[]}`, `"`+ref2+`":{"name":"","members":[`+body, 1)
}

func invite(iss, mail, role, exp string) string {
	return `{"iss":"` + iss + `","email":"` + mail + `","role":"` + role + `","exp":` + exp + `}`
}

func TestEmail(t *testing.T) {
	if MaxEmailBytes != 254 {
		t.Fatalf("MaxEmailBytes %d", MaxEmailBytes)
	}
	if f, ok := Email("Asha@Example.TEST"); !ok || f != "asha@example.test" {
		t.Fatalf("%q %v", f, ok)
	}
	for _, s := range []string{"", "a@", "@b", "a@b@c", "a b@c", "é@b", strings.Repeat("a", 252) + "@bc"} {
		if f, ok := Email(s); ok || f != "" {
			t.Errorf("Email(%q) = %q, %v", s, f, ok)
		}
	}
}

// Member and admin e-mails are optional, last, and in Email form.
func TestDashfile_MemberAndAdminEmail(t *testing.T) {
	ok := withProject(`{"iss":"i","sub":"s","role":"owner","email":"asha@example.test"},{"iss":"i","sub":"t","role":"developer"}]}`)
	ok = strings.TrimSuffix(ok, "}") + `,"admins":[{"iss":"i","sub":"s","email":"asha@example.test"},{"iss":"i","sub":"t"}]}`
	f, err := Parse([]byte(ok))
	if err != nil {
		t.Fatal(err)
	}
	if m := f.Projects[ref2].Members; m[0].Email != "asha@example.test" || m[1].Email != "" || f.Admins[0].Email != "asha@example.test" || f.Admins[1].Email != "" {
		t.Fatalf("%+v %+v", m, f.Admins)
	}
	if b, err := f.Marshal(); err != nil || string(b) != ok {
		t.Fatalf("round trip: %v\n%s\n%s", err, b, ok)
	}
	long := strings.Repeat("a", MaxEmailBytes-len("@x.test")) + "@x.test"
	if _, err := Parse([]byte(withProject(`{"iss":"i","sub":"s","role":"owner","email":"` + long + `"}]}`))); err != nil {
		t.Fatalf("e-mail at its cap: %v", err)
	}
	for name, mail := range map[string]string{
		"upper case": "Asha@example.test", "no at": "asha", "two at": "a@b@c", "space": "a b@c",
		"too long": "a" + long, "control": `a\n@b`, "non-ASCII": "é@b.test", "number": "1",
	} {
		q := `"` + mail + `"`
		if mail == "1" {
			q = "1"
		}
		for _, s := range []string{
			withProject(`{"iss":"i","sub":"s","role":"owner","email":` + q + `}]}`),
			strings.TrimSuffix(good, "}") + `,"admins":[{"iss":"i","sub":"s","email":` + q + `}]}`,
		} {
			if _, err := Parse([]byte(s)); err == nil {
				t.Errorf("%s: accepted %s", name, s)
			}
		}
	}
	for name, s := range map[string]string{
		"member null email": withProject(`{"iss":"i","sub":"s","role":"owner","email":null}]}`),
		"member twice":      withProject(`{"iss":"i","sub":"s","role":"owner","email":"a@b","email":"a@b"}]}`),
		"member Email":      withProject(`{"iss":"i","sub":"s","role":"owner","Email":"a@b"}]}`),
		"admin repeated":    strings.TrimSuffix(good, "}") + `,"admins":[{"iss":"i","sub":"s","email":"a@b"},{"iss":"i","sub":"s","email":"c@d"}]}`,
	} {
		if _, err := Parse([]byte(s)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	f, _ = Parse([]byte(good))
	p := f.Projects[ref1]
	p.Members = append([]Member(nil), p.Members...)
	p.Members[0].Email = "Asha@example.test"
	f.Projects[ref1] = p
	if _, err := f.Marshal(); err == nil {
		t.Fatal("Marshal wrote a member e-mail not in its form")
	}
	f, _ = Parse([]byte(good))
	f.Admins = []Admin{{Iss: "i", Sub: "s", Email: "x"}}
	if _, err := f.Marshal(); err == nil {
		t.Fatal("Marshal wrote an admin e-mail not in its form")
	}
}

// Invitations: optional and last in a project, strict, capped per project and
// in the whole file.
func TestDashfile_Invites(t *testing.T) {
	f, err := Parse([]byte(good))
	if err != nil || f.Projects[ref2].Invites != nil {
		t.Fatalf("absent: %v", err)
	}
	if b, _ := f.Marshal(); strings.Contains(string(b), "invites") {
		t.Fatal("a file without invitations names them")
	}
	ok := withProject(`],"invites":[` + invite("i", "asha@example.test", "owner", "1") + "," + invite("j", "asha@example.test", "read_only", "1800000000") + "," + invite("i", "ravi@example.test", "developer", "2") + `]}`)
	if f, err = Parse([]byte(ok)); err != nil {
		t.Fatal(err)
	}
	want := Invite{Iss: "j", Email: "asha@example.test", Role: "read_only", Exp: 1800000000}
	if in := f.Projects[ref2].Invites; len(in) != 3 || in[1] != want {
		t.Fatalf("%+v", in)
	}
	if b, err := f.Marshal(); err != nil || string(b) != ok {
		t.Fatalf("round trip: %v\n%s\n%s", err, b, ok)
	}
	// With an MCP member before it.
	mcp := withProject(`],"mcp":{"tokens":[]},"invites":[` + invite("i", "a@b", "owner", "1") + `]}`)
	if f, err := Parse([]byte(mcp)); err != nil || f.Projects[ref2].MCP == nil || len(f.Projects[ref2].Invites) != 1 {
		t.Fatalf("with mcp: %v", err)
	}
	many := func(n int) string {
		return repeat(n, func(i int) string { return invite("i", "p"+strconv.Itoa(i)+"@example.test", "owner", "1") })
	}
	if _, err := Parse([]byte(withProject(`],"invites":[` + many(MaxInvites) + `]}`))); err != nil {
		t.Fatalf("%d invitations: %v", MaxInvites, err)
	}
	long := strings.Repeat("~", 255)
	for name, s := range map[string]string{
		"too many":        withProject(`],"invites":[` + many(MaxInvites+1) + `]}`),
		"duplicate":       withProject(`],"invites":[` + invite("i", "a@b", "owner", "1") + "," + invite("i", "a@b", "developer", "2") + `]}`),
		"upper case":      withProject(`],"invites":[` + invite("i", "A@b", "owner", "1") + `]}`),
		"empty e-mail":    withProject(`],"invites":[` + invite("i", "", "owner", "1") + `]}`),
		"bad e-mail":      withProject(`],"invites":[` + invite("i", "ab", "owner", "1") + `]}`),
		"empty iss":       withProject(`],"invites":[` + invite("", "a@b", "owner", "1") + `]}`),
		"iss of 256":      withProject(`],"invites":[` + invite(long+"~", "a@b", "owner", "1") + `]}`),
		"control iss":     withProject(`],"invites":[` + invite(`i\n`, "a@b", "owner", "1") + `]}`),
		"bad role":        withProject(`],"invites":[` + invite("i", "a@b", "admin", "1") + `]}`),
		"empty role":      withProject(`],"invites":[` + invite("i", "a@b", "", "1") + `]}`),
		"exp 0":           withProject(`],"invites":[` + invite("i", "a@b", "owner", "0") + `]}`),
		"exp negative":    withProject(`],"invites":[` + invite("i", "a@b", "owner", "-1") + `]}`),
		"exp fraction":    withProject(`],"invites":[` + invite("i", "a@b", "owner", "1.5") + `]}`),
		"exp string":      withProject(`],"invites":[{"iss":"i","email":"a@b","role":"owner","exp":"1"}]}`),
		"missing exp":     withProject(`],"invites":[{"iss":"i","email":"a@b","role":"owner"}]}`),
		"unknown member":  withProject(`],"invites":[{"iss":"i","email":"a@b","role":"owner","exp":1,"x":1}]}`),
		"repeated key":    withProject(`],"invites":[{"iss":"i","email":"a@b","email":"c@d","role":"owner","exp":1}]}`),
		"null":            withProject(`],"invites":null}`),
		"object":          withProject(`],"invites":{}}`),
		"twice":           withProject(`],"invites":[],"invites":[]}`),
		"case variant":    withProject(`],"Invites":[]}`),
		"invite in admin": strings.TrimSuffix(good, "}") + `,"invites":[]}`,
	} {
		if _, err := Parse([]byte(s)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// The whole file's cap, by Marshal and by Parse.
	f, _ = Parse([]byte(good))
	f.Projects = map[string]Project{}
	for p := 0; p <= MaxInviteRows/MaxInvites; p++ {
		ref := strings.Repeat("a", 16) + strconv.Itoa(1000+p)
		pr := Project{Members: []Member{}}
		for i := range MaxInvites {
			pr.Invites = append(pr.Invites, Invite{Iss: "i", Email: "p" + strconv.Itoa(i) + "@x", Role: "owner", Exp: 1})
		}
		f.Projects[ref] = pr
	}
	if _, err := f.Marshal(); err == nil || !strings.Contains(err.Error(), "invitations, more than") {
		t.Fatalf("Marshal wrote %d invitations: %v", (MaxInviteRows/MaxInvites+1)*MaxInvites, err)
	}
	delete(f.Projects, strings.Repeat("a", 16)+strconv.Itoa(1000))
	b, err := f.Marshal()
	if err != nil {
		t.Fatalf("%d invitations: %v", MaxInviteRows, err)
	}
	if _, err := Parse(b); err != nil {
		t.Fatal(err)
	}
	f.Projects[strings.Repeat("a", 16)+"0999"] = Project{Members: []Member{}, Invites: []Invite{{Iss: "i", Email: "q@x", Role: "owner", Exp: 1}}}
	if _, err := f.Marshal(); err == nil {
		t.Fatalf("Marshal wrote %d invitations", MaxInviteRows+1)
	}
}
