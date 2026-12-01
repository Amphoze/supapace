package gateway

import (
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestReauth_ASignInBegunBeforeTheLogOut: the session endpoint reads the
// marker itself. An attempt begun on an unmarked host — its request to the
// issuer asked for no new authentication — and finished after a log-out
// marked the host is refused unless its token says it was made after the
// log-out; the refused one leaves the marker as it is.
func TestReauth_ASignInBegunBeforeTheLogOut(t *testing.T) {
	e := newAuthEnv(t)
	now := time.Now().Unix()
	mark := reauthCookie + "=" + strconv.FormatInt(now, 10)
	for name, c := range map[string]struct {
		authTime int64 // 0: absent
		ok       bool
	}{
		"the issuer's older session": {now - 3600, false},
		"no auth_time":               {0, false},
		"a new authentication":       {now, true},
	} {
		at := e.login(t, dhostA, "?return=%2Fp")
		if q := at.loc.Query(); q.Has("prompt") || q.Has("max_age") {
			t.Fatalf("%s: an unmarked login asks for a new authentication", name)
		}
		claims := idClaims(subOwnerA, at.nonce)
		if c.authTime != 0 {
			claims["auth_time"] = c.authTime
		}
		w := e.sessionPost(t, dhostA, idToken(t, issuerSigner, claims), at.state, at.cookie+"; "+mark)
		if !c.ok {
			if w.Code != 401 || sessionSet(w) || len(reauthLines(w)) != 0 {
				t.Errorf("%s: %d, session set %v, marker lines %q; want 401, none, none", name, w.Code, sessionSet(w), reauthLines(w))
			}
			continue
		}
		e.signedIn(t, name, w, at, refA, subOwnerA)
		if l := reauthLines(w); len(l) != 1 || l[0] != clearReauthLine {
			t.Errorf("%s: the marker is not cleared: %q", name, l)
		}
	}
}

// TestReauth_AMarkerAheadOfTheClock: the marker's value is not signed. One
// that names a time ahead of the gateway's clock counts as now: the login
// asks for a new authentication, a token made now signs in and clears it,
// and a token of the issuer's older session is still refused.
func TestReauth_AMarkerAheadOfTheClock(t *testing.T) {
	e := newAuthEnv(t)
	now := time.Now().Unix()
	for _, ahead := range []string{strconv.FormatInt(now+10*365*24*3600, 10), "9223372036854775807"} {
		mark := reauthCookie + "=" + ahead
		at := e.login(t, dhostA, "?return=%2Fp", "Cookie", mark)
		if at.loc.Query().Get("max_age") != "1" {
			t.Fatalf("a marker ahead of the clock does not ask: %s", at.loc)
		}
		claims := idClaims(subOwnerA, at.nonce)
		claims["auth_time"] = now - 3600
		if w := e.sessionPost(t, dhostA, idToken(t, issuerSigner, claims), at.state, at.cookie+"; "+mark); w.Code != 401 || sessionSet(w) {
			t.Errorf("marker %s, an older session: %d, session set %v", ahead, w.Code, sessionSet(w))
		}
		at = e.login(t, dhostA, "?return=%2Fp", "Cookie", mark)
		claims = idClaims(subOwnerA, at.nonce)
		claims["auth_time"] = now
		w := e.sessionPost(t, dhostA, idToken(t, issuerSigner, claims), at.state, at.cookie+"; "+mark)
		e.signedIn(t, "marker "+ahead+", a new authentication", w, at, refA, subOwnerA)
		if l := reauthLines(w); len(l) != 1 || l[0] != clearReauthLine {
			t.Errorf("marker %s: not cleared: %q", ahead, l)
		}
	}
}

// TestReauth_TheRetryIsJudgedToo: an attempt that is the one retry is held
// to the marker as a first attempt is.
func TestReauth_TheRetryIsJudgedToo(t *testing.T) {
	e := newAuthEnv(t)
	now := time.Now().Unix()
	mark := reauthCookie + "=" + strconv.FormatInt(now-120, 10)
	at := e.login(t, dhostA, "?return=%2Fp&retry=1", "Cookie", mark)
	if !strings.HasPrefix(at.state, "v1."+refA+"."+at.a+".1.") || !slices.Contains([]string{"121", "122", "123"}, at.loc.Query().Get("max_age")) {
		t.Fatalf("the retry's login: %s", at.loc)
	}
	claims := idClaims(subOwnerA, at.nonce)
	claims["auth_time"] = now - 3600
	if w := e.sessionPost(t, dhostA, idToken(t, issuerSigner, claims), at.state, at.cookie+"; "+mark); w.Code != 401 || sessionSet(w) || len(reauthLines(w)) != 0 {
		t.Errorf("a retry with the issuer's older session: %d, session set %v, marker lines %q", w.Code, sessionSet(w), reauthLines(w))
	}
}
