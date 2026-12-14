package gateway

import (
	"context"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/dashfile"
	"github.com/Amphoze/supapace/internal/dashtok"
	"github.com/Amphoze/supapace/internal/wakesock"
)

// otherBid is a second browser of the same person.
const otherBid = "BBBBBBBBBBBBBBBBBBBBBB"

// bidN is the n-th made-up browser id.
func bidN(n int) string {
	return strings.Repeat("C", 18) + string(rune('A'+n/26/26%26)) + string(rune('A'+n/26%26)) + string(rune('A'+n%26)) + "x"
}

// endedAt is the notBefore of d's memory entry for (p, bid); 0: none.
func endedAt(d *Dashboard, p principal, bid string) int64 {
	d.mu.Lock()
	defer d.mu.Unlock()
	if e, ok := d.ended[browserKey{p, bid}]; ok {
		return e.notBefore
	}
	return 0
}

// noteEnded puts an acknowledged entry into d's memory.
func noteEnded(d *Dashboard, p principal, bid string, notBefore int64) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.ended == nil {
		d.ended = map[browserKey]*endedRec{}
	}
	d.ended[browserKey{p, bid}] = &endedRec{notBefore: notBefore}
}

// endedOf is the number of d's memory entries of p.
func endedOf(d *Dashboard, p principal) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	n := 0
	for k := range d.ended {
		if k.p == p {
			n++
		}
	}
	return n
}

func pendingOf(d *Dashboard, p principal, bid string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	e, ok := d.ended[browserKey{p, bid}]
	return ok && e.pending
}

func signInCount(d *Dashboard, c signInCause) int64 {
	d.mu.Lock()
	defer d.mu.Unlock()
	if n := d.signIns["_"]; n != nil {
		return n[c]
	}
	return 0
}

// fakeSink records the log-outs sent; err is its answer; gate, when set,
// holds each send until it is closed.
type fakeSink struct {
	mu            sync.Mutex
	err           error
	gate          chan struct{}
	got           []wakesock.LogOut
	sending, peak int
}

func (f *fakeSink) LogOut(ctx context.Context, l wakesock.LogOut) error {
	f.mu.Lock()
	f.sending++
	f.peak = max(f.peak, f.sending)
	gate, err := f.gate, f.err
	f.got = append(f.got, l)
	f.mu.Unlock()
	defer func() { f.mu.Lock(); f.sending--; f.mu.Unlock() }()
	if gate != nil {
		select {
		case <-gate:
		case <-ctx.Done():
			return wakesock.ErrUnavailable
		}
	}
	return err
}

func (f *fakeSink) set(err error) { f.mu.Lock(); f.err = err; f.mu.Unlock() }

// accepted reports whether a request on ref's host with the session token
// tok passes the session rules.
func (e *authEnv) accepted(ref, tok string) bool {
	host := signInH
	if ref != "_" {
		host = hostOf(ref)
	}
	r := get(host, "/", "Cookie", sessionCookie+"="+tok)
	_, ok := e.d.session(r, e.d.table.cur.Load(), ref, time.Now())
	return ok
}

// A log-out ends this browser's sessions of the person on every host: the
// start host, another project host, the sign-in host, and a host past the
// chain's hops. Control: the same person's sessions of another browser.
func TestLogOut_CopiedCookiesRefusedOnEveryHost(t *testing.T) {
	e := newAuthEnv(t)
	far := refsN(maxHops + 1)
	e.setTable(t, func(f *dashfile.File) { member(f, subOwnerA, append([]string{refB}, far...)...) })
	sink := &fakeSink{}
	e.d.SetLogOutSink(sink)
	now := time.Now().Unix()
	refs := []string{refA, refB, "_", far[maxHops]}
	copies, others := map[string]string{}, map[string]string{}
	for _, ref := range refs {
		copies[ref] = e.sessionIn(t, ref, issuer, subOwnerA, testBid, now-10, 3600)
		others[ref] = e.sessionIn(t, ref, issuer, subOwnerA, otherBid, now-10, 3600)
		if !e.accepted(ref, copies[ref]) || !e.accepted(ref, others[ref]) {
			t.Fatalf("%s: before the log-out, a session is refused", ref)
		}
	}
	hops, _ := e.chain(t, dhostA, sessionCookie+"="+copies[refA])
	if len(hops) != maxHops+1 || hops[0].ticket == nil || !hops[0].ticket.More || hops[0].ticket.Pending {
		t.Fatalf("the chain: %d hops, first ticket %+v", len(hops), hops[0].ticket)
	}
	if res, more := e.outcomeAt(t, hops[len(hops)-1].loc); res != logOutRecorded || !more {
		t.Errorf("the chain ends with %q, more %v", res, more)
	}
	for _, ref := range refs {
		if e.accepted(ref, copies[ref]) {
			t.Errorf("%s: the copied cookie is accepted after the log-out", ref)
		}
		if !e.accepted(ref, others[ref]) {
			t.Errorf("%s: another browser's session is refused after the log-out", ref)
		}
	}
	if len(sink.got) != 1 || sink.got[0].Iss != issuer || sink.got[0].Sub != subOwnerA || sink.got[0].Browser != testBid ||
		sink.got[0].NotBefore != now+1 && sink.got[0].NotBefore != now+2 {
		t.Errorf("sent: %+v", sink.got)
	}
	if signInCount(e.d, causeLogOut) != 1 || signInCount(e.d, causeLogOutPending) != 0 {
		t.Error("the acknowledged log-out was not counted as such")
	}
}

// Without the daemon's acknowledgement the copy is refused all the same,
// the ticket and the end of the chain say pending, and the entry is sent
// again until the daemon has it. Control: a sink that answers.
func TestLogOut_PendingUntilTheDaemonHasIt(t *testing.T) {
	for _, down := range []bool{true, false} {
		e := newAuthEnv(t)
		e.setTable(t, func(f *dashfile.File) { member(f, subOwnerA, refB) })
		sink := &fakeSink{}
		if down {
			sink.err = wakesock.ErrUnavailable
		}
		e.d.SetLogOutSink(sink)
		now := time.Now().Unix()
		tok := e.sessionIn(t, refA, issuer, subOwnerA, testBid, now-10, 3600)
		hops, _ := e.chain(t, dhostA, sessionCookie+"="+tok)
		if e.accepted(refA, tok) {
			t.Errorf("down %v: the copy is accepted", down)
		}
		if tk := hops[0].ticket; tk == nil || tk.Pending != down {
			t.Errorf("down %v: ticket %+v", down, tk)
		}
		if loc := hops[len(hops)-1].loc; e.outcomeFor(t, loc) != map[bool]string{true: logOutPending, false: logOutRecorded}[down] {
			t.Errorf("down %v: the chain ends at %q", down, loc)
		}
		p := principal{issuer, subOwnerA}
		if pendingOf(e.d, p, testBid) != down {
			t.Errorf("down %v: pending %v", down, pendingOf(e.d, p, testBid))
		}
		if !down {
			continue
		}
		if signInCount(e.d, causeLogOutPending) != 1 {
			t.Error("the pending log-out was not counted")
		}
		e.d.resendPending(context.Background())
		if !pendingOf(e.d, p, testBid) {
			t.Error("still failing: the entry is no longer pending")
		}
		sink.set(nil)
		e.d.resendPending(context.Background())
		if pendingOf(e.d, p, testBid) || e.accepted(refA, tok) {
			t.Error("the daemon is back: the entry is still pending, or the copy accepted")
		}
	}
	// A one-project principal's log-out: no hop, the end says pending.
	e := newAuthEnv(t)
	e.d.SetLogOutSink(nil)
	hops, _ := e.chain(t, dhostA, e.sessionOf(t, refA, subROA))
	if len(hops) != 1 || e.outcomeFor(t, hops[0].loc) != logOutPending {
		t.Errorf("no sink, no hop: %+v", hops)
	}
}

// A new gateway reads the log-outs from the file: a session of the browser
// from before the row is refused, another browser's and a later one are not.
func TestLogOut_FromTheFile(t *testing.T) {
	e := newAuthEnv(t)
	now := time.Now().Unix()
	tok := e.sessionIn(t, refA, issuer, subOwnerA, testBid, now-10, 3600)
	other := e.sessionIn(t, refA, issuer, subOwnerA, otherBid, now-10, 3600)
	if !e.accepted(refA, tok) {
		t.Fatal("control: refused without the row")
	}
	e.setTable(t, func(f *dashfile.File) {
		f.LoggedOut = []dashfile.LogOut{{Iss: issuer, Sub: subOwnerA, Browser: testBid, NotBefore: now - 5}}
	})
	if e.accepted(refA, tok) || !e.accepted(refA, other) {
		t.Error("with a browser's row")
	}
	if !e.accepted(refA, e.sessionIn(t, refA, issuer, subOwnerA, testBid, now-5, 3600)) {
		t.Error("a session from the row's second is refused")
	}
	e.setTable(t, func(f *dashfile.File) {
		f.LoggedOut = []dashfile.LogOut{{Iss: issuer, Sub: subOwnerA, NotBefore: now - 5}}
	})
	if e.accepted(refA, tok) || e.accepted(refA, other) {
		t.Error("an every-browser row leaves a session from before it")
	}
}

// A ninth browser of one principal folds the principal's entries into its
// every-browser entry; another principal is unaffected.
func TestLogOut_NinthBrowserFolds(t *testing.T) {
	e := newAuthEnv(t)
	dt := e.d.table.cur.Load()
	p, q := principal{issuer, subOwnerA}, principal{issuer, subDevA}
	now := time.Now().Unix()
	e.d.endLogOut(context.Background(), dt, q, testBid, now)
	for i := range maxEndedPerPrincipal {
		e.d.endLogOut(context.Background(), dt, p, bidN(i), now+int64(i))
	}
	if len(e.d.ended) != maxEndedPerPrincipal+1 || signInCount(e.d, causeLogOutFolded) != 0 {
		t.Fatalf("8 browsers: %d entries", len(e.d.ended))
	}
	e.d.endLogOut(context.Background(), dt, p, bidN(8), now+20)
	if len(e.d.ended) != 2 || endedAt(e.d, p, "") != now+21 || endedAt(e.d, q, testBid) != now+1 || signInCount(e.d, causeLogOutFolded) != 1 {
		t.Errorf("the ninth: %d entries, \"\" at %d", len(e.d.ended), endedAt(e.d, p, ""))
	}
	if got := e.d.endedNotBefore(dt, p, bidN(0)); got != now+21 {
		t.Errorf("a folded browser: notBefore %d", got)
	}
}

// A full memory drops acknowledged entries the table holds and keeps the
// new one; full of entries it cannot drop, it keeps none, counts it and
// reports the log-out not acknowledged.
func TestLogOut_FullMemory(t *testing.T) {
	now := time.Now().Unix()
	fill := func(e *authEnv, pending bool) {
		e.d.ended = map[browserKey]*endedRec{}
		for i := range maxEnded {
			e.d.ended[browserKey{principal{issuer, "x"}, bidN(i)}] = &endedRec{notBefore: now - 100, pending: pending}
		}
	}
	rows := func(f *dashfile.File) {
		for i := range maxEnded {
			f.LoggedOut = append(f.LoggedOut, dashfile.LogOut{Iss: issuer, Sub: "x", Browser: bidN(i), NotBefore: now - 100})
		}
	}
	p := principal{issuer, subOwnerA}

	e := newAuthEnv(t)
	e.setTable(t, rows)
	fill(e, false)
	e.d.SetLogOutSink(&fakeSink{err: wakesock.ErrUnavailable})
	if e.d.endLogOut(context.Background(), e.d.table.cur.Load(), p, testBid, now) != logOutPending || endedAt(e.d, p, testBid) != now+1 || len(e.d.ended) != 1 {
		t.Errorf("covered entries: %d left, new at %d", len(e.d.ended), endedAt(e.d, p, testBid))
	}

	e = newAuthEnv(t)
	e.setTable(t, rows)
	fill(e, true)
	e.d.SetLogOutSink(&fakeSink{err: wakesock.ErrUnavailable})
	if e.d.endLogOut(context.Background(), e.d.table.cur.Load(), p, testBid, now) != logOutRefused || endedAt(e.d, p, testBid) != 0 ||
		len(e.d.ended) != maxEnded || signInCount(e.d, causeLogOutFull) != 1 {
		t.Errorf("pending entries: %d kept, new at %d", len(e.d.ended), endedAt(e.d, p, testBid))
	}
	hops, _ := e.chain(t, dhostA, e.sessionOf(t, refA, subROA))
	if e.outcomeFor(t, hops[len(hops)-1].loc) != logOutRefused {
		t.Errorf("full: the chain ends at %q", hops[len(hops)-1].loc)
	}

	// The daemon full: the entry stays, is not sent again, and is counted.
	e = newAuthEnv(t)
	sink := &fakeSink{err: wakesock.ErrFull}
	e.d.SetLogOutSink(sink)
	if e.d.endLogOut(context.Background(), e.d.table.cur.Load(), p, testBid, now) != logOutRefused || endedAt(e.d, p, testBid) != now+1 ||
		pendingOf(e.d, p, testBid) || signInCount(e.d, causeLogOutFull) != 1 {
		t.Error("the daemon full")
	}
	e.d.resendPending(context.Background())
	if len(sink.got) != 1 {
		t.Errorf("an entry the daemon had no room for was sent again: %d", len(sink.got))
	}
}

// Only a member gets a record: a non-member signed in on the sign-in host
// logs out with nothing recorded or counted; a member removed by the daemon
// meanwhile gets the entry dropped; the page says both were not recorded.
func TestLogOut_MembersOnly(t *testing.T) {
	e := newAuthEnv(t)
	e.d.SetLogOutSink(&fakeSink{})
	hops, _ := e.chain(t, signInH, sessionCookie+"="+e.session(t, "_", issuer, "stranger", time.Now().Unix()-10, 3600))
	if len(e.d.ended) != 0 || e.outcomeFor(t, hops[0].loc) != logOutRefused || signInCount(e.d, causeLogOutPending) != 0 {
		t.Errorf("a non-member: %d entries, ends at %q", len(e.d.ended), hops[0].loc)
	}
	hops, _ = e.chain(t, signInH, sessionCookie+"="+e.session(t, "_", issuer, subROA, time.Now().Unix()-10, 3600))
	if len(e.d.ended) != 1 || e.outcomeFor(t, hops[len(hops)-1].loc) != logOutRecorded {
		t.Errorf("control, a member: %d entries, ends at %q", len(e.d.ended), hops[len(hops)-1].loc)
	}

	e = newAuthEnv(t)
	e.d.SetLogOutSink(&fakeSink{err: wakesock.ErrNotMember})
	hops, _ = e.chain(t, dhostA, e.sessionOf(t, refA, subROA))
	if len(e.d.ended) != 0 || e.outcomeFor(t, hops[0].loc) != logOutRefused || signInCount(e.d, causeLogOutPending) != 1 {
		t.Errorf("removed meanwhile: %d entries, ends at %q", len(e.d.ended), hops[0].loc)
	}
}

// A session cookie that has run out still ends the browser's sessions, once;
// a forged one, a revoked one, none at all and a copy already used end none.
func TestLogOut_FromAnExpiredOrMissingCookie(t *testing.T) {
	e := newAuthEnv(t)
	e.d.SetLogOutSink(&fakeSink{})
	now := time.Now().Unix()
	p := principal{issuer, subOwnerA}
	live := e.sessionIn(t, refB, issuer, subOwnerA, testBid, now-4000, 7200)
	e.setTable(t, func(f *dashfile.File) { member(f, subOwnerA, refB) })
	expired := e.sessionIn(t, refA, issuer, subOwnerA, testBid, now-7200, 3600)

	forged, _ := dashtok.SignSession(otherKey(t), dashtok.Session{Iss: issuer, Sub: subOwnerA, Ref: refA, Bid: testBid, Iat: now - 7200, Exp: now - 3600})
	for name, cookie := range map[string]string{"none": "", "forged": sessionCookie + "=" + forged,
		"two":     sessionCookie + "=" + expired + "; " + sessionCookie + "=" + expired,
		"too old": sessionCookie + "=" + e.sessionIn(t, refA, issuer, subOwnerA, testBid, now-40000, 3600)} {
		hops, _ := e.chain(t, dhostA, cookie)
		if len(e.d.ended) != 0 || len(hops) != 1 || hops[0].loc != signedOutURL+"?ended=0" {
			t.Errorf("%s: %d entries, %+v", name, len(e.d.ended), hops)
		}
	}
	hops, _ := e.chain(t, dhostA, sessionCookie+"="+expired)
	if endedAt(e.d, p, testBid) == 0 || len(hops) != 2 || hops[0].ticket == nil || e.accepted(refB, live) {
		t.Errorf("an expired cookie: %d hops, the live copy accepted %v", len(hops), e.accepted(refB, live))
	}
	// The same copy again: ended by its own log-out.
	before := endedAt(e.d, p, testBid)
	time.Sleep(time.Until(time.Unix(before, 0)))
	if hops, _ := e.chain(t, dhostA, sessionCookie+"="+expired); hops[0].loc != signedOutURL+"?ended=0" || endedAt(e.d, p, testBid) != before {
		t.Errorf("a used copy: %+v", hops)
	}
	// A revoked principal's unexpired copy.
	e.setTable(t, func(f *dashfile.File) {
		f.Revoked = []dashfile.Revocation{{Iss: issuer, Sub: subDevA, NotBefore: now}}
	})
	if hops, _ := e.chain(t, dhostA, e.sessionOf(t, refA, subDevA)); hops[0].loc != signedOutURL+"?ended=0" || endedAt(e.d, principal{issuer, subDevA}, testBid) != 0 {
		t.Errorf("a revoked copy: %+v", hops)
	}
	// A cross-site navigation shows no cookie (SameSite=Strict): nothing.
	w := e.ask(t, get(dhostA, "/-/auth/logout", navTo("cross-site")...))
	if w.Code != http.StatusFound || !strings.HasSuffix(w.Header().Get("Location"), "?ended=0") {
		t.Errorf("cross-site: %d %s", w.Code, w.Header().Get("Location"))
	}
}

// One send at a time: a second log-out while the daemon holds the first
// waits logOutWait and is then pending. Control: a fast daemon acknowledges
// both.
func TestLogOut_OneSendInFlight(t *testing.T) {
	for _, slow := range []bool{true, false} {
		e := newAuthEnv(t)
		sink := &fakeSink{}
		if slow {
			sink.gate = make(chan struct{})
		}
		e.d.SetLogOutSink(sink)
		dt := e.d.table.cur.Load()
		now := time.Now().Unix()
		acks := make(chan bool, 2)
		for _, sub := range []string{subOwnerA, subDevA} {
			go func() {
				acks <- e.d.endLogOut(context.Background(), dt, principal{issuer, sub}, testBid, now) == logOutRecorded
			}()
		}
		a, b := <-acks, <-acks
		if slow && (a || b || sink.peak != 1) || !slow && !(a && b) {
			t.Errorf("slow %v: acknowledged %v %v, %d in flight at most", slow, a, b, sink.peak)
		}
		if slow {
			close(sink.gate)
		}
	}
}

// An MCP request is never refused by an every-browser record: its session
// carries no browser and the MCP check is its own. A cookie session is.
func TestLogOut_EveryBrowserRecordLeavesMCP(t *testing.T) {
	e := newAuthEnv(t)
	now := time.Now().Unix()
	noteEnded(e.d, principal{issuer, subOwnerA}, "", now+1)
	if e.accepted(refA, e.session(t, refA, issuer, subOwnerA, now-10, 3600)) {
		t.Error("a cookie session from before an every-browser record")
	}
	// The MCP check reads the revocations only (dashmcp.go), never endedNotBefore.
	if dt := e.d.table.cur.Load(); dt.notBefore[principal{issuer, subOwnerA}] != 0 {
		t.Error("the record reached the revocations")
	}
}

// A file whose log-out is more than the longest session and a minute ahead is
// refused whole, as any bad file: such a row would hold a place, and refuse a
// browser, past any session's life.
func TestLogOut_FileRowNotFarAhead(t *testing.T) {
	now := time.Now().Unix()
	f := dfile(3)
	f.LoggedOut = []dashfile.LogOut{{Iss: issuer, Sub: subOwnerA, Browser: testBid, NotBefore: now + dashfile.MaxLogOutAhead - 5}}
	if _, err := buildDash(f, studioDom); err != nil {
		t.Fatalf("control, within the bound: %v", err)
	}
	f.LoggedOut[0].NotBefore = now + dashfile.MaxLogOutAhead + 60
	if _, err := buildDash(f, studioDom); err == nil {
		t.Fatal("a log-out past the longest session ahead loaded")
	}
}

// A copy issued endedKeep ago, past the longest session, starts no log-out:
// the record that ended it may be gone, and it would end the browser's later
// sessions once more. Control: an expired copy issued less than the longest
// session ago still ends them.
func TestLogOut_TooOldACopyStartsNothing(t *testing.T) {
	e := newAuthEnv(t)
	now := time.Now().Unix()
	p := principal{issuer, subOwnerA}
	old := e.session(t, refA, issuer, subOwnerA, now-endedKeep-10, 3600)
	if hops, _ := e.chain(t, dhostA, sessionCookie+"="+old); hops[0].loc != signedOutURL+"?ended=0" || len(e.d.ended) != 0 {
		t.Errorf("issued %d s ago: %q, %d entries", endedKeep+10, hops[0].loc, len(e.d.ended))
	}
	young := e.session(t, refA, issuer, subOwnerA, now-endedKeep+120, 3600)
	if hops, _ := e.chain(t, dhostA, sessionCookie+"="+young); e.outcomeFor(t, hops[len(hops)-1].loc) != logOutRecorded || endedAt(e.d, p, testBid) == 0 {
		t.Errorf("control, issued %d s ago: %q", endedKeep-120, hops[len(hops)-1].loc)
	}
}

// Acknowledged entries the daemon folded into the principal's every-browser
// row are covered by that row and dropped from a full memory. Control: an
// every-browser row older than the entries covers none.
func TestLogOut_FullMemoryDropsFoldedEntries(t *testing.T) {
	now := time.Now().Unix()
	p := principal{issuer, subOwnerA}
	for _, c := range []struct {
		name string
		row  int64
		kept bool
	}{{"folded", now - 50, true}, {"control, an older row", now - 200, false}} {
		e := newAuthEnv(t)
		e.setTable(t, func(f *dashfile.File) {
			f.LoggedOut = append(f.LoggedOut, dashfile.LogOut{Iss: issuer, Sub: "x", NotBefore: c.row})
		})
		e.d.ended = map[browserKey]*endedRec{}
		for i := range maxEnded {
			e.d.ended[browserKey{principal{issuer, "x"}, bidN(i)}] = &endedRec{notBefore: now - 100}
		}
		e.d.SetLogOutSink(&fakeSink{err: wakesock.ErrUnavailable})
		e.d.endLogOut(context.Background(), e.d.table.cur.Load(), p, testBid, now)
		if kept := endedAt(e.d, p, testBid) == now+1; kept != c.kept {
			t.Errorf("%s: the new entry kept %v, %d entries", c.name, kept, len(e.d.ended))
		}
	}
}

// A session made in the second of a log-out of its browser is issued at that
// log-out's not-before, a second ahead of the clock. A log-out with that
// session in the same second ends it too: its copy is refused afterwards.
// Control: the same person's session of another browser, issued the same
// second, is not.
func TestLogOut_EndsTheSessionThatMadeIt_IssuedASecondAhead(t *testing.T) {
	e := newAuthEnv(t)
	e.d.SetLogOutSink(&fakeSink{})
	for time.Now().Nanosecond() > 300e6 { // the whole case within one second
		time.Sleep(10 * time.Millisecond)
	}
	now := time.Now().Unix()
	p := principal{issuer, subOwnerA}
	noteEnded(e.d, p, testBid, now+1) // a log-out of this browser in this second
	iat := e.d.endedNotBefore(e.d.table.cur.Load(), p, testBid)
	if iat != now+1 {
		t.Fatalf("a sign-in now would be issued at %d, want %d", iat, now+1)
	}
	copied := e.sessionIn(t, refA, issuer, subOwnerA, testBid, iat, 3600)
	other := e.sessionIn(t, refA, issuer, subOwnerA, otherBid, iat, 3600)
	if !e.accepted(refA, copied) || !e.accepted(refA, other) {
		t.Fatal("before the log-out, a session is refused")
	}
	hops, _ := e.chain(t, dhostA, sessionCookie+"="+copied)
	if res := e.outcomeFor(t, hops[len(hops)-1].loc); res != logOutRecorded {
		t.Fatalf("the log-out: %q, want recorded", res)
	}
	if e.accepted(refA, copied) {
		t.Error("the page says recorded, and a copy of the session that logged out is still accepted")
	}
	if !e.accepted(refA, other) {
		t.Error("control: another browser's session is refused")
	}
}

// A revocation's row lives as long as the longest session and no longer; a
// copy issued that long ago may have been revoked by a row now gone, so it
// starts no log-out: a revoked copy never ends the sessions its browser made
// since. Control: a copy issued less than the longest session ago starts one.
func TestLogOut_ACopyPastARevocationsLifeStartsNothing(t *testing.T) {
	e := newAuthEnv(t)
	e.d.SetLogOutSink(&fakeSink{})
	now := time.Now().Unix()
	p := principal{issuer, subOwnerA}
	old := e.sessionIn(t, refA, issuer, subOwnerA, testBid, now-maxSessionSeconds-30, 3600)
	if hops, _ := e.chain(t, dhostA, sessionCookie+"="+old); hops[0].loc != signedOutURL+"?ended=0" || endedAt(e.d, p, testBid) != 0 {
		t.Errorf("issued %d s ago: %q, a record from %d", maxSessionSeconds+30, hops[0].loc, endedAt(e.d, p, testBid))
	}
	young := e.sessionIn(t, refA, issuer, subOwnerA, testBid, now-maxSessionSeconds+120, 3600)
	if hops, _ := e.chain(t, dhostA, sessionCookie+"="+young); e.outcomeFor(t, hops[len(hops)-1].loc) != logOutRecorded || endedAt(e.d, p, testBid) == 0 {
		t.Errorf("control, issued %d s ago: %q", maxSessionSeconds-120, hops[len(hops)-1].loc)
	}
}

// A dashboard admin who is a member of no project logs out: the log-out is
// recorded, and a copy of the session cookie no longer opens the access
// module's page nor passes its post.
func TestLogOut_AdminWithoutMembership(t *testing.T) {
	e, fc := adminEnv(t)
	e.setTable(t, func(f *dashfile.File) { f.Admins = []dashfile.Admin{{Iss: issuer, Sub: "only-admin"}} })
	sink := &fakeSink{}
	e.d.SetLogOutSink(sink)
	copied := sessionCookie + "=" + e.sessionIn(t, "_", issuer, "only-admin", testBid, time.Now().Unix()-10, 3600)
	if w := e.askAction(t, get(signInH, "/team", append(navTo("none"), "Cookie", copied)...), "'self'"); w.Code != 200 || !strings.Contains(w.Body.String(), `<h1>Team</h1>`) {
		t.Fatalf("before the log-out: %d", w.Code)
	}
	hops, _ := e.chain(t, signInH, copied)
	if got := e.outcomeFor(t, hops[len(hops)-1].loc); got != logOutRecorded || len(sink.got) != 1 {
		t.Fatalf("the admin's log-out: %q, %d sent", got, len(sink.got))
	}
	for _, p := range []string{"/", "/team"} {
		if w := e.ask(t, get(signInH, p, append(navTo("none"), "Cookie", copied)...)); w.Code == 200 {
			t.Errorf("the copy still opens %s: %d", p, w.Code)
		}
	}
	w := e.ask(t, post(signInH, adminMemberPath, grantForm(tokenOf(copied)), sameOrigin(copied)...))
	if w.Code != http.StatusUnauthorized || fc.n() != 0 {
		t.Errorf("the copy's post: %d, %d changes", w.Code, fc.n())
	}
}
