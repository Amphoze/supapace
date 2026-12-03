package main

import (
	"bytes"
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// Every fleet command is in the usage text under its own name, so that its
// help and its usage errors print its lines and only its lines.
func TestUsage_EveryFleetVerbHasItsLines(t *testing.T) {
	var verbs []string
	for v := range fleetVerbs {
		verbs = append(verbs, v)
	}
	slices.Sort(verbs)
	for _, v := range verbs {
		u := commandUsage(v)
		if !strings.HasPrefix(u, "  "+v+" ") || strings.Count(u, "\n  fleet ") != 0 {
			t.Errorf("%s: its usage lines are %q", v, u)
			continue
		}
		var out, errs bytes.Buffer
		if code := runFleet(append(strings.Fields(v), "--help"), &out, &errs); code != 0 || out.String() != "usage:\n"+u {
			t.Errorf("%s --help: exit %d, stdout %q, stderr %q", v, code, out.String(), errs.String())
		}
	}
}

// A delete on a node of a fleet ends by saying what is left to do for the
// fleet: the note of its result. Control: a result without it says nothing.
func TestNoted_FleetDelete(t *testing.T) {
	var b bytes.Buffer
	noted(&b, []byte(`{"id":7,"state":"done","result":{"fleet":"deleted on this node; run supapace fleet ledger sync to record it for the fleet"}}`))
	noted(&b, []byte(`{"id":8,"state":"done","result":{}}`))
	if b.String() != "supapace: deleted on this node; run supapace fleet ledger sync to record it for the fleet\n" {
		t.Fatalf("%q", b.String())
	}
}

// Enabling Storage on a node of a fleet says that the project can then not be
// moved. Controls: a node in no fleet says only that objects are in no backup;
// another service asks the node nothing about the fleet.
func TestServiceEnable_StorageOnAFleetNode(t *testing.T) {
	const ref = "abcdefghij0123456789"
	f := newFake(t, reply{200, `{"node":"a","fleet":"f1"}`}, reply{200, `{}`})
	_, errOut, code := f.run(t, "service", "enable", ref, "storage", "--no-wait")
	reqs := f.requests()
	if code != 0 || len(reqs) != 2 || reqs[0].method != "GET" || reqs[0].uri != "/v1/fleet/self" || reqs[1].method != "PUT" ||
		!strings.Contains(errOut, sayStorage) || !strings.Contains(errOut, storageNotice) {
		t.Fatalf("exit %d, requests %+v, stderr %q", code, reqs, errOut)
	}
	f = newFake(t, reply{409, `{"code":"not_in_fleet"}`}, reply{200, `{}`})
	if _, errOut, code := f.run(t, "service", "enable", ref, "storage", "--no-wait"); code != 0 || strings.Contains(errOut, sayStorage) ||
		!strings.Contains(errOut, storageNotice) {
		t.Fatalf("control, no fleet: exit %d, stderr %q", code, errOut)
	}
	f = newFake(t, reply{200, `{}`})
	if _, errOut, code := f.run(t, "service", "enable", ref, "realtime", "--no-wait"); code != 0 || len(f.requests()) != 1 || strings.Contains(errOut, sayStorage) {
		t.Fatalf("control, another service: exit %d, requests %+v, stderr %q", code, f.requests(), errOut)
	}
}

// A sentence the commands print names no flag this build does not have.
// Control: the flags the sentences do name are in the usage text.
func TestSay_NamesOnlyFlagsOfThisBuild(t *testing.T) {
	flag := regexp.MustCompile("--[a-z][a-z-]+")
	named := 0
	for _, s := range []string{sayOffline, sayHistory, sayDNS, sayStorage, sayFunctions, sayIssuers} {
		for _, f := range flag.FindAllString(s, -1) {
			named++
			if !strings.Contains(usageText(), f) {
				t.Errorf("%q names %s, which no command takes", s, f)
			}
		}
	}
	if named < 2 {
		t.Fatalf("control: %d flags named", named)
	}
}

// The usage text names every state the list filters by.
func TestUsage_ListNamesTheFleetStates(t *testing.T) {
	u := commandUsage("project list")
	for _, s := range []string{"provisioning", "parked", "moved", "importing", "fenced", "aborted"} {
		if !strings.Contains(u, s) {
			t.Errorf("project list's usage does not name %s:\n%s", s, u)
		}
	}
}

// A target that has signed its claim refuses to wipe or replace its import:
// the move then ends there or is given back, and nothing is asked again. The
// give-back is advised for that refusal only. Control: any other refusal of
// the same calls.
func TestMove_SignedClaimIsPromoteOrGiveBack(t *testing.T) {
	offer := nodeB + " POST /v1/fleet/import/" + mvRef + "/offer"
	wipe := nodeB + " POST /v1/fleet/import/" + mvRef + "/wipe"
	rows := nodeB + " POST /v1/fleet/import/" + mvRef + "/rows"
	for _, code := range []string{"claim_signed", "conflict"} {
		signed := code == "claim_signed"
		w := newWorld(t)
		w.answer[offer] = []string{code, code}
		_, errOut, exit := w.move("start")
		if exit != 1 || w.count(offer) != 1 || !strings.Contains(errOut, `"code":"`+code+`"`) ||
			strings.Contains(errOut, "fleet move give-back") != signed || strings.Contains(errOut, "fleet move resume") != signed {
			t.Errorf("an offer refused %s: %d, %d calls, %s", code, exit, w.count(offer), errOut)
		}

		w = newWorld(t)
		w.fail[rows] = 1
		w.move("start")
		w.answer[wipe] = []string{code, code}
		out, errOut, exit := w.move("abort")
		if exit != 0 || w.count(wipe) != 1 || !strings.Contains(out, `"target_wiped":false`) || !strings.Contains(errOut, `"code":"`+code+`"`) ||
			strings.Contains(errOut, "fleet move give-back") != signed || strings.Contains(errOut, "abort again") == signed {
			t.Errorf("a wipe refused %s: %d, %d calls, %s %s", code, exit, w.count(wipe), out, errOut)
		}
	}
}

// A promotion that ends at its claim because the import's wipe was queued
// first is an aborted move: said so, and not something to run again.
// Control: a promotion that failed otherwise.
func TestMove_PromotionRefusedByAWipeIsAnAbortedMove(t *testing.T) {
	for says, aborted := range map[string]bool{"conflict: the import's wipe is queued": true, "internal: boom": false} {
		w := newWorld(t)
		w.failKind["import-promote"] = true
		w.failSays = map[string]string{"import-promote": says}
		_, errOut, exit := w.move("start")
		if exit != 1 || !strings.Contains(errOut, says) || strings.Contains(errOut, "the move is aborted on "+nodeB) != aborted {
			t.Errorf("%q: %d %s", says, exit, errOut)
		}
	}
}

// The plan's notes promise what the plan prints: sizes, and no time estimate
// while its estimate carries none.
func TestMovePlan_NotesPromiseNoTimeEstimate(t *testing.T) {
	w := newWorld(t)
	out, errOut, code := w.move("plan")
	var v struct {
		Estimate map[string]any
		Notes    []string
	}
	if err := json.Unmarshal([]byte(out), &v); code != 0 || err != nil || len(v.Notes) == 0 {
		t.Fatalf("plan: %d %v %s %s", code, err, out, errOut)
	}
	if tm, has := v.Estimate["time"]; !has || tm != nil {
		t.Fatalf("the estimate's time: %v (this test pins the sentence said while it is null)", tm)
	}
	notes := strings.Join(v.Notes, "\n")
	if strings.Contains(notes, "prints an estimate") || !strings.Contains(notes, "no time estimate") {
		t.Errorf("the notes: %s", notes)
	}
}
