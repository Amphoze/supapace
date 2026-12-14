package dashfile

import (
	"strconv"
	"strings"
	"testing"
)

func withAdmins(rows string) string {
	return strings.TrimSuffix(good, "}") + `,"admins":[` + rows + `]}`
}

func admin(iss, sub string) string { return `{"iss":"` + iss + `","sub":"` + sub + `"}` }

// The admins member is optional, last, and strict when present; a file without
// admins is written without it.
func TestDashfile_Admins(t *testing.T) {
	f, err := Parse([]byte(good))
	if err != nil || f.Admins != nil {
		t.Fatalf("absent: %v %+v", err, f.Admins)
	}
	if b, err := f.Marshal(); err != nil || string(b) != good || strings.Contains(string(b), "admins") {
		t.Fatalf("no admins, not byte-identical: %v\n%s", err, b)
	}
	ok := withAdmins(admin("https://issuer.test", "user-1") + "," + admin("https://issuer.test", "user-2"))
	if f, err = Parse([]byte(ok)); err != nil {
		t.Fatal(err)
	}
	want := []Admin{{Iss: "https://issuer.test", Sub: "user-1"}, {Iss: "https://issuer.test", Sub: "user-2"}}
	if len(f.Admins) != 2 || f.Admins[0] != want[0] || f.Admins[1] != want[1] {
		t.Fatalf("%+v", f.Admins)
	}
	if b, err := f.Marshal(); err != nil || string(b) != ok {
		t.Fatalf("round trip: %v\n%s\n%s", err, b, ok)
	}
	// With log-outs too: both optional members, in their order.
	both := strings.TrimSuffix(withLogOuts(logOut("i", "s", bid, "1")), "}") + `,"admins":[` + admin("i", "s") + `]}`
	if f, err := Parse([]byte(both)); err != nil || len(f.Admins) != 1 || len(f.LoggedOut) != 1 {
		t.Fatalf("with log-outs: %v", err)
	} else if b, err := f.Marshal(); err != nil || string(b) != both {
		t.Fatalf("with log-outs, round trip: %v\n%s", err, b)
	}
	if MaxAdmins != 64 {
		t.Fatalf("MaxAdmins %d", MaxAdmins)
	}
	many := func(n int) string {
		return repeat(n, func(i int) string { return admin("i", "s"+strconv.Itoa(i)) })
	}
	if _, err := Parse([]byte(withAdmins(many(MaxAdmins)))); err != nil {
		t.Fatalf("%d admins: %v", MaxAdmins, err)
	}
	long := strings.Repeat("~", 255)
	if _, err := Parse([]byte(withAdmins(admin(long, long)))); err != nil {
		t.Fatalf("at the bounds: %v", err)
	}
	for name, s := range map[string]string{
		"too many":       withAdmins(many(MaxAdmins + 1)),
		"duplicate":      withAdmins(admin("i", "s") + "," + admin("i", "s")),
		"empty iss":      withAdmins(admin("", "s")),
		"empty sub":      withAdmins(admin("i", "")),
		"iss of 256":     withAdmins(admin(long+"~", "s")),
		"sub of 256":     withAdmins(admin("i", long+"~")),
		"control sub":    withAdmins(admin("i", `s\n`)),
		"non-ASCII sub":  withAdmins(admin("i", "sé")),
		"null":           strings.TrimSuffix(good, "}") + `,"admins":null}`,
		"object":         strings.TrimSuffix(good, "}") + `,"admins":{}}`,
		"unknown member": withAdmins(`{"iss":"i","sub":"s","x":1}`),
		"missing member": withAdmins(`{"iss":"i"}`),
		"repeated key":   withAdmins(`{"iss":"i","sub":"s","sub":"t"}`),
		"case variant":   withAdmins(`{"iss":"i","Sub":"s"}`),
		"number sub":     withAdmins(`{"iss":"i","sub":1}`),
		"twice":          strings.TrimSuffix(withAdmins(admin("i", "s")), "}") + `,"admins":[]}`,
	} {
		if _, err := Parse([]byte(s)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	f, _ = Parse([]byte(good))
	f.Admins = []Admin{{Iss: "i", Sub: "s"}, {Iss: "i", Sub: "s"}}
	if _, err := f.Marshal(); err == nil {
		t.Fatal("Marshal wrote a duplicate admin")
	}
	f.Admins = []Admin{{Iss: "i", Sub: ""}}
	if _, err := f.Marshal(); err == nil {
		t.Fatal("Marshal wrote an empty subject")
	}
	f.Admins = make([]Admin, MaxAdmins+1)
	for i := range f.Admins {
		f.Admins[i] = Admin{Iss: "i", Sub: strconv.Itoa(i)}
	}
	if _, err := f.Marshal(); err == nil {
		t.Fatalf("Marshal wrote %d admins", MaxAdmins+1)
	}
}
