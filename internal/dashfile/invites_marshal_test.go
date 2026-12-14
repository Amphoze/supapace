package dashfile

import (
	"reflect"
	"strconv"
	"strings"
	"testing"
)

// A file built in Go with e-mail labels and invitations goes through Marshal
// and Parse unchanged; Marshal refuses each invitation Parse refuses, at the
// boundary of each rule.
func TestDashfile_InvitesMarshalRules(t *testing.T) {
	base := func() File {
		f, err := Parse([]byte(good))
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	withInvites := func(ins ...Invite) File {
		f := base()
		p := f.Projects[ref2]
		p.Invites = ins
		f.Projects[ref2] = p
		return f
	}
	long := strings.Repeat("a", MaxEmailBytes-len("@x.test")) + "@x.test"
	ok := withInvites(
		Invite{Iss: "i", Email: "a@b", Role: "owner", Exp: 1},
		Invite{Iss: "j", Email: "a@b", Role: "developer", Exp: 1 << 53},
		Invite{Iss: "i", Email: long, Role: "read_only", Exp: 2},
	)
	ok.Admins = []Admin{{Iss: "i", Sub: "s", Email: long}}
	b, err := ok.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	back, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(back.Projects[ref2].Invites, ok.Projects[ref2].Invites) || !reflect.DeepEqual(back.Admins, ok.Admins) {
		t.Fatalf("round trip:\n%+v\n%+v", back.Projects[ref2], ok.Projects[ref2])
	}
	if b2, err := back.Marshal(); err != nil || string(b2) != string(b) {
		t.Fatalf("second marshal differs: %v", err)
	}
	full := make([]Invite, MaxInvites)
	for i := range full {
		full[i] = Invite{Iss: "i", Email: "p" + strconv.Itoa(i) + "@x", Role: "owner", Exp: 1}
	}
	if _, err := withInvites(full...).Marshal(); err != nil {
		t.Fatalf("%d invitations: %v", MaxInvites, err)
	}
	for name, f := range map[string]File{
		"one more than the cap": withInvites(append(full, Invite{Iss: "i", Email: "q@x", Role: "owner", Exp: 1})...),
		"duplicate":             withInvites(Invite{Iss: "i", Email: "a@b", Role: "owner", Exp: 1}, Invite{Iss: "i", Email: "a@b", Role: "owner", Exp: 1}),
		"duplicate other role":  withInvites(Invite{Iss: "i", Email: "a@b", Role: "owner", Exp: 1}, Invite{Iss: "i", Email: "a@b", Role: "developer", Exp: 9}),
		"upper case":            withInvites(Invite{Iss: "i", Email: "A@b", Role: "owner", Exp: 1}),
		"e-mail of 255":         withInvites(Invite{Iss: "i", Email: "a" + long, Role: "owner", Exp: 1}),
		"empty e-mail":          withInvites(Invite{Iss: "i", Role: "owner", Exp: 1}),
		"empty issuer":          withInvites(Invite{Email: "a@b", Role: "owner", Exp: 1}),
		"role admin":            withInvites(Invite{Iss: "i", Email: "a@b", Role: "admin", Exp: 1}),
		"role empty":            withInvites(Invite{Iss: "i", Email: "a@b", Exp: 1}),
		"role Owner":            withInvites(Invite{Iss: "i", Email: "a@b", Role: "Owner", Exp: 1}),
		"exp 0":                 withInvites(Invite{Iss: "i", Email: "a@b", Role: "owner", Exp: 0}),
		"exp -1":                withInvites(Invite{Iss: "i", Email: "a@b", Role: "owner", Exp: -1}),
	} {
		if _, err := f.Marshal(); err == nil {
			t.Errorf("%s: Marshal wrote it", name)
		}
	}
}
