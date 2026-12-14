package wakesock

import (
	"context"
	"errors"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// seenHandler is handler with the sign-in report.
type seenHandler struct {
	handler
	smu   sync.Mutex
	seen  []Seen
	err   error
	block chan struct{}
}

func (h *seenHandler) Seen(ctx context.Context, s Seen) error {
	h.smu.Lock()
	h.seen = append(h.seen, s)
	err, block := h.err, h.block
	h.smu.Unlock()
	if block != nil {
		select {
		case <-block:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return err
}

func (h *seenHandler) reports() []Seen {
	h.smu.Lock()
	defer h.smu.Unlock()
	return append([]Seen(nil), h.seen...)
}

var okSeen = Seen{Iss: "https://issuer.example.test", Sub: "user-1", Email: "asha@example.test"}

func seenBody(s Seen) string {
	return `{"iss":` + strconv.Quote(s.Iss) + `,"sub":` + strconv.Quote(s.Sub) + `,"email":` + strconv.Quote(s.Email) + `}`
}

// A report reaches the handler as sent: 204; any handler error is 503 and the
// client's ErrUnavailable, and nothing of it crosses.
func TestSeen_AnswersAndErrors(t *testing.T) {
	if SeenBound != 3*time.Second || SeenWait != SeenBound+time.Second {
		t.Fatalf("SeenBound %v, SeenWait %v", SeenBound, SeenWait)
	}
	h := &seenHandler{}
	path := serve(t, os.Getuid(), h)
	c := NewClient(path)
	if err := c.Seen(context.Background(), okSeen); err != nil {
		t.Fatal(err)
	}
	if got := h.reports(); len(got) != 1 || got[0] != okSeen {
		t.Fatalf("the handler was told %+v", got)
	}
	hc := rawClient(path)
	if status, got := post(t, hc, "/v1/seen", seenBody(okSeen)); status != http.StatusNoContent || got != "" {
		t.Errorf("listener: %d %q", status, got)
	}
	h.smu.Lock()
	h.err = errors.New("MARKER")
	h.smu.Unlock()
	if err := c.Seen(context.Background(), okSeen); !errors.Is(err, ErrUnavailable) || strings.Contains(err.Error(), "MARKER") {
		t.Errorf("handler error: %v", err)
	}
	if status, got := post(t, hc, "/v1/seen", seenBody(okSeen)); status != http.StatusServiceUnavailable || got != `{"code":"unavailable"}` {
		t.Errorf("handler error, listener: %d %s", status, got)
	}
}

// The client reads only 204 as recorded.
func TestSeen_ClientReadsExactAnswers(t *testing.T) {
	for _, status := range []int{200, 400, 404, 409, 503} {
		path := sockPath(t)
		srv := fakeListener(t, path, status, `{"code":"x"}`)
		if err := NewClient(path).Seen(context.Background(), okSeen); !errors.Is(err, ErrUnavailable) {
			t.Errorf("%d: %v", status, err)
		}
		srv.Close()
	}
}

// A body outside the form, or above 1 KiB, is refused before the handler.
func TestSeen_StrictBodyAndSize(t *testing.T) {
	h := &seenHandler{}
	hc := rawClient(serve(t, os.Getuid(), h))
	good := seenBody(okSeen)
	long := strings.Repeat("~", 255)
	mail := strings.Repeat("a", 254-len("@example.test")) + "@example.test"
	edge := Seen{Iss: long, Sub: long, Email: mail}
	if len(seenBody(edge)) > maxSeen {
		t.Fatalf("control body of %d bytes", len(seenBody(edge)))
	}
	for _, s := range []Seen{okSeen, edge, {Iss: "i", Sub: " ", Email: "a@b"}} {
		if status, got := post(t, hc, "/v1/seen", seenBody(s)); status != http.StatusNoContent {
			t.Fatalf("control %+v: %d %s", s, status, got)
		}
	}
	at1K := good[:len(good)-1] + strings.Repeat(" ", maxSeen-len(good)) + "}"
	if status, got := post(t, hc, "/v1/seen", at1K); status != http.StatusNoContent || len(at1K) != 1024 {
		t.Fatalf("a body of 1 KiB: %d %s", status, got)
	}
	h.smu.Lock()
	h.seen = nil
	h.smu.Unlock()
	with := func(f func(s *Seen)) string { s := okSeen; f(&s); return seenBody(s) }
	for name, body := range map[string]string{
		"empty":           ``,
		"empty object":    `{}`,
		"array":           `[1]`,
		"null":            `null`,
		"unknown member":  good[:len(good)-1] + `,"x":"1"}`,
		"repeated member": good[:len(good)-1] + `,"sub":"user-2"}`,
		"case variant":    strings.Replace(good, `"email"`, `"Email"`, 1),
		"missing email":   `{"iss":"i","sub":"s"}`,
		"missing sub":     `{"iss":"i","email":"a@b"}`,
		"missing iss":     `{"sub":"s","email":"a@b"}`,
		"number sub":      `{"iss":"i","sub":1,"email":"a@b"}`,
		"null email":      `{"iss":"i","sub":"s","email":null}`,
		"two objects":     good + ` {}`,
		"trailing":        good + `x`,
		"empty iss":       with(func(s *Seen) { s.Iss = "" }),
		"empty sub":       with(func(s *Seen) { s.Sub = "" }),
		"empty email":     with(func(s *Seen) { s.Email = "" }),
		"iss of 256":      with(func(s *Seen) { s.Iss = long + "~" }),
		"sub of 256":      with(func(s *Seen) { s.Sub = long + "~" }),
		"control in sub":  with(func(s *Seen) { s.Sub = "s\n" }),
		"upper e-mail":    with(func(s *Seen) { s.Email = "Asha@example.test" }),
		"no at":           with(func(s *Seen) { s.Email = "asha" }),
		"two at":          with(func(s *Seen) { s.Email = "a@b@c" }),
		"space in e-mail": with(func(s *Seen) { s.Email = "a sha@example.test" }),
		"e-mail of 255":   with(func(s *Seen) { s.Email = "a" + mail }),
		"above 1 KiB":     good[:len(good)-1] + strings.Repeat(" ", maxSeen-len(good)+1) + "}",
		"far above 1 KiB": good + strings.Repeat(" ", maxBody),
	} {
		if status, got := post(t, hc, "/v1/seen", body); status != http.StatusBadRequest || got != `{"code":"bad_request"}` {
			t.Errorf("%s: %d %s", name, status, got)
		}
	}
	if resp, err := hc.Get("http://wake/v1/seen"); err != nil || resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("GET: %v %v", resp, err)
	}
	if got := h.reports(); len(got) != 0 {
		t.Errorf("the handler was told %d reports outside the form", len(got))
	}
}

// A handler without the report answers it 404 and the client reports no
// answer; no socket sends nothing; a peer of another uid is not answered.
func TestSeen_NotOffered(t *testing.T) {
	if err := NewClient(serve(t, os.Getuid(), &handler{})).Seen(context.Background(), okSeen); !errors.Is(err, ErrUnavailable) {
		t.Errorf("no SeenHandler: %v", err)
	}
	if status, got := post(t, rawClient(serve(t, os.Getuid(), &memberHandler{})), "/v1/seen", seenBody(okSeen)); status != http.StatusNotFound || got != `{"code":"not_found"}` {
		t.Errorf("no SeenHandler: %d %s, want 404", status, got)
	}
	if err := NewClient(sockPath(t)).Seen(context.Background(), okSeen); !errors.Is(err, ErrUnavailable) {
		t.Errorf("no socket: %v", err)
	}
	h := &seenHandler{}
	if err := NewClient(serve(t, os.Getuid()+1, h)).Seen(context.Background(), okSeen); !errors.Is(err, ErrUnavailable) || len(h.reports()) != 0 {
		t.Errorf("another uid: %v, told %d", err, len(h.reports()))
	}
}

// A handler that outlives SeenBound is answered unavailable at it.
func TestSeen_Bound(t *testing.T) {
	if testing.Short() {
		t.Skip("waits SeenBound")
	}
	h := &seenHandler{block: make(chan struct{})}
	defer close(h.block)
	c := NewClient(serve(t, os.Getuid(), h))
	start := time.Now()
	if err := c.Seen(context.Background(), okSeen); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("a stuck handler: %v", err)
	}
	if d := time.Since(start); d < SeenBound || d >= SeenWait {
		t.Fatalf("answered after %v", d)
	}
}

// memberEmailBody is memberBody with an email member.
func memberEmailBody(c MemberChange) string {
	b := memberBody(c)
	return b[:len(b)-1] + `,"email":` + strconv.Quote(c.Email) + `}`
}

// A change by e-mail: exactly one of sub and email, the e-mail in its form;
// the two invitation results cross both sides.
func TestMember_ByEmail(t *testing.T) {
	h := &memberHandler{}
	path := serve(t, os.Getuid(), h)
	c := NewClient(path)
	byMail := okChange
	byMail.Sub, byMail.Iss, byMail.Email = "", "", "asha@example.test"
	for _, r := range []string{"invited", "cancelled", "granted"} {
		want := MemberResult{Result: r, InForce: true}
		h.set(want, nil)
		if got, err := c.ChangeMember(context.Background(), byMail); err != nil || got != want {
			t.Errorf("%s: %+v %v", r, got, err)
		}
	}
	if got := h.calls(); len(got) != 3 || got[0] != byMail {
		t.Fatalf("the handler was told %+v", got)
	}
	hc := rawClient(path)
	if status, got := post(t, hc, "/v1/member", memberEmailBody(byMail)); status != http.StatusOK || got != `{"result":"granted","in_force":true}`+"\n" {
		t.Errorf("listener: %d %q", status, got)
	}
	// An email member written empty is no e-mail: a change by subject.
	withSub := okChange
	if status, got := post(t, hc, "/v1/member", memberEmailBody(withSub)); status != http.StatusOK {
		t.Errorf("empty email beside a subject: %d %s", status, got)
	}
	h.mmu.Lock()
	h.told = nil
	h.mmu.Unlock()
	both := okChange
	both.Email = "asha@example.test"
	with := func(f func(c *MemberChange)) string { m := byMail; f(&m); return memberEmailBody(m) }
	for name, body := range map[string]string{
		"both sub and email": memberEmailBody(both),
		"neither":            with(func(c *MemberChange) { c.Email = "" }),
		"upper case":         with(func(c *MemberChange) { c.Email = "Asha@example.test" }),
		"not an address":     with(func(c *MemberChange) { c.Email = "asha" }),
		"two at":             with(func(c *MemberChange) { c.Email = "a@b@c" }),
		"space":              with(func(c *MemberChange) { c.Email = "a sha@b" }),
		"e-mail of 255":      with(func(c *MemberChange) { c.Email = strings.Repeat("a", 255-len("@b")) + "@b" }),
		"number email":       strings.Replace(memberEmailBody(byMail), `"email":"asha@example.test"`, `"email":1`, 1),
		"null email":         strings.Replace(memberEmailBody(byMail), `"email":"asha@example.test"`, `"email":null`, 1),
		"email twice":        memberEmailBody(byMail)[:len(memberEmailBody(byMail))-1] + `,"email":"asha@example.test"}`,
		"Email":              strings.Replace(memberEmailBody(byMail), `"email"`, `"Email"`, 1),
	} {
		if status, got := post(t, hc, "/v1/member", body); status != http.StatusBadRequest || got != `{"code":"bad_request"}` {
			t.Errorf("%s: %d %s", name, status, got)
		}
	}
	if got := h.calls(); len(got) != 0 {
		t.Errorf("the handler was told %d changes outside the form", len(got))
	}
	// The client reads the two new results and refuses others as before.
	for body, ok := range map[string]bool{
		`{"result":"invited","in_force":true}`:    true,
		`{"result":"cancelled","in_force":false}`: true,
		`{"result":"Invited","in_force":true}`:    false,
		`{"result":"uninvited","in_force":true}`:  false,
	} {
		p := sockPath(t)
		srv := fakeListener(t, p, 200, body)
		_, err := NewClient(p).ChangeMember(context.Background(), byMail)
		if ok != (err == nil) {
			t.Errorf("%s: %v", body, err)
		}
		srv.Close()
	}
}
