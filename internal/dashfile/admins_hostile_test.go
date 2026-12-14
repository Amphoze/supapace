package dashfile

import (
	"reflect"
	"strconv"
	"strings"
	"testing"
)

// An empty "admins" array is held to the log-outs' rule: whatever Parse does
// with "logged_out":[], it does with "admins":[] (parity), and Marshal never
// writes either.
func TestAdminsHostile_EmptyArrayParityWithLoggedOut(t *testing.T) {
	_, lerr := Parse([]byte(strings.TrimSuffix(good, "}") + `,"logged_out":[]}`))
	f, aerr := Parse([]byte(strings.TrimSuffix(good, "}") + `,"admins":[]}`))
	if (lerr == nil) != (aerr == nil) {
		t.Fatalf("logged_out [] -> %v; admins [] -> %v", lerr, aerr)
	}
	if aerr == nil {
		b, err := f.Marshal()
		if err != nil || strings.Contains(string(b), "admins") || string(b) != good {
			t.Errorf("accepted [] must render as the file without the member: %v\n%s", err, b)
		}
	}
	// A non-nil empty slice is the same as none when written.
	g, _ := Parse([]byte(good))
	g.Admins = []Admin{}
	if b, err := g.Marshal(); err != nil || string(b) != good {
		t.Errorf("empty slice: %v\n%s", err, b)
	}
}

// Member order and company: admins is the last optional member, after
// logged_out; neither order nor repetition nor stray members after it parse.
func TestAdminsHostile_PlacementInTheFile(t *testing.T) {
	a := `"admins":[` + admin("i", "s") + `]`
	lo := `"logged_out":[` + logOut("i", "s", bid, "1") + `]`
	base := strings.TrimSuffix(good, "}")
	if _, err := Parse([]byte(base + "," + lo + "," + a + "}")); err != nil {
		t.Fatalf("logged_out then admins: %v", err)
	}
	if _, err := Parse([]byte(base + "," + a + "}")); err != nil {
		t.Fatalf("admins alone: %v", err)
	}
	// Member order is free in this parser, for the old members and for admins alike.
	for name, s := range map[string]string{
		"admins before logged_out": base + "," + a + "," + lo + "}",
		"admins first member":      `{"admins":[` + admin("i", "s") + `],` + strings.TrimPrefix(good, "{"),
		"admin members swapped":    withAdmins(`{"sub":"s","iss":"i"}`),
	} {
		if _, err := Parse([]byte(s)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, s := range map[string]string{
		"admins twice":        base + "," + a + "," + a + "}",
		"member after admins": base + "," + a + `,"x":1}`,
		"admins renamed":      base + "," + strings.Replace(a, "admins", "Admins", 1) + "}",
		"admins plural typo":  base + "," + strings.Replace(a, "admins", "admin", 1) + "}",
		"admins in a project": strings.Replace(good, `"name":"Shop",`, `"name":"Shop","admins":[],`, 1),
		"admins as a string":  base + `,"admins":"x"}`,
		"admins nested array": base + `,"admins":[[]]}`,
		"admin as null":       base + `,"admins":[null]}`,
		"admin as string":     base + `,"admins":["i"]}`,
		"iss null":            withAdmins(`{"iss":null,"sub":"s"}`),
		"sub array":           withAdmins(`{"iss":"i","sub":["s"]}`),
		"iss twice":           withAdmins(`{"iss":"i","iss":"i","sub":"s"}`),
		"del byte":            withAdmins("{\"iss\":\"i\",\"sub\":\"s\x7f\"}"),
		"del escape":          withAdmins(`{"iss":"i","sub":"s\u007f"}`),
		"nul escape":          withAdmins(`{"iss":"\u0000","sub":"s"}`),
		"trailing after file": withAdmins(admin("i", "s")) + " {}",
		"65th duplicate":      withAdmins(repeat(64, func(i int) string { return admin("i", "s"+strconv.Itoa(i)) }) + "," + admin("i", "s0")),
	} {
		if _, err := Parse([]byte(s)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// Identity is the pair: the same sub under another issuer, and a subject that
// differs only in case or by a trailing space, are different admins.
func TestAdminsHostile_IdentityIsThePair(t *testing.T) {
	rows := admin("i", "s") + "," + admin("j", "s") + "," + admin("i", "S") + "," + admin("i", "s ")
	f, err := Parse([]byte(withAdmins(rows)))
	if err != nil || len(f.Admins) != 4 {
		t.Fatalf("%v %+v", err, f.Admins)
	}
	// "iss"/"sub" swapped values are a different pair, not a repeat
	if _, err := Parse([]byte(withAdmins(admin("a", "b") + "," + admin("b", "a")))); err != nil {
		t.Fatalf("swapped pair: %v", err)
	}
	// the duplicate is found at any distance
	rows = admin("i", "dup") + "," + repeat(62, func(i int) string { return admin("i", "x"+strconv.Itoa(i)) }) + "," + admin("i", "dup")
	if _, err := Parse([]byte(withAdmins(rows))); err == nil {
		t.Error("a duplicate 63 rows apart was accepted")
	}
	g := f
	g.Admins = []Admin{{Iss: "i", Sub: "s"}, {Iss: "i", Sub: "t"}, {Iss: "i", Sub: "s"}}
	if _, err := g.Marshal(); err == nil {
		t.Error("Marshal wrote a distant duplicate")
	}
}

// Round trips at 0, 1 and 64 admins keep order and values, and the 64th
// member is the last one a file may carry.
func TestAdminsHostile_RoundTripCounts(t *testing.T) {
	for _, n := range []int{0, 1, 2, 63, 64} {
		f, _ := Parse([]byte(good))
		for i := 0; i < n; i++ {
			f.Admins = append(f.Admins, Admin{Iss: "https://issuer.test", Sub: "u" + strconv.Itoa(n-i)}) // not sorted: the writer's order is kept
		}
		b, err := f.Marshal()
		if err != nil {
			t.Fatalf("%d: %v", n, err)
		}
		if n == 0 && string(b) != good {
			t.Fatalf("0 admins is not the file it always was:\n%s", b)
		}
		g, err := Parse(b)
		if err != nil {
			t.Fatalf("%d: parse: %v", n, err)
		}
		if n == 0 {
			if g.Admins != nil {
				t.Errorf("0: %+v", g.Admins)
			}
		} else if !reflect.DeepEqual(g.Admins, f.Admins) {
			t.Errorf("%d: admins changed in the round trip", n)
		}
		b2, err := g.Marshal()
		if err != nil || string(b2) != string(b) {
			t.Errorf("%d: second render differs: %v", n, err)
		}
	}
	f, _ := Parse([]byte(good))
	for i := 0; i < MaxAdmins+1; i++ {
		f.Admins = append(f.Admins, Admin{Iss: "i", Sub: strconv.Itoa(i)})
	}
	if _, err := f.Marshal(); err == nil {
		t.Error("Marshal wrote 65 admins")
	}
	f.Admins = f.Admins[:MaxAdmins]
	if _, err := f.Marshal(); err != nil {
		t.Errorf("64: %v", err)
	}
}

// The cap is enforced while reading: 65 admins that are also malformed beyond
// the cap fail, and a 65-row array of oversized strings does not parse.
func TestAdminsHostile_CapOnRead(t *testing.T) {
	many := func(n int) string { return repeat(n, func(i int) string { return admin("i", "s"+strconv.Itoa(i)) }) }
	if _, err := Parse([]byte(withAdmins(many(65)))); err == nil {
		t.Error("65 accepted")
	}
	if _, err := Parse([]byte(withAdmins(many(64)))); err != nil {
		t.Errorf("64: %v", err)
	}
	if _, err := Parse([]byte(withAdmins(many(1000)))); err == nil {
		t.Error("1000 accepted")
	}
	// 65 rows whose 65th is an unterminated array: refused, not hung
	if _, err := Parse([]byte(strings.TrimSuffix(good, "}") + `,"admins":[` + many(65) + ",")); err == nil {
		t.Error("truncated accepted")
	}
}

// The cap is enforced while reading, before the value is built: a file of
// many thousands of admin rows costs about what one of 65 rows does.
func TestAdminsHostile_CapRefusesBeforeBuilding(t *testing.T) {
	file := func(n int) []byte {
		return []byte(withAdmins(repeat(n, func(i int) string { return admin("i", "s"+strconv.Itoa(i)) })))
	}
	small, huge := file(MaxAdmins+1), file(50000)
	cost := func(b []byte) float64 {
		return testing.AllocsPerRun(5, func() {
			if _, err := Parse(b); err == nil {
				t.Fatal("accepted")
			}
		})
	}
	if s, h := cost(small), cost(huge); h > 2*s {
		t.Errorf("%.0f allocations for %d rows, %.0f for %d: the cap is not applied while reading", h, 50000, s, MaxAdmins+1)
	}
}
