package wakesock

import (
	"context"
	"errors"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

// deadlineHandler records the deadline the handler is given.
type deadlineHandler struct {
	handler
	left chan time.Duration
}

func (h *deadlineHandler) Seen(ctx context.Context, s Seen) error {
	d, ok := ctx.Deadline()
	if !ok {
		h.left <- -1
		return nil
	}
	h.left <- time.Until(d)
	return nil
}

// Every method but POST is refused, a query or another path is not the
// report, and the handler hears of none of them.
func TestSeen_MethodsAndPaths(t *testing.T) {
	h := &seenHandler{}
	path := serve(t, os.Getuid(), h)
	hc := rawClient(path)
	for _, m := range []string{http.MethodGet, http.MethodPut, http.MethodDelete, http.MethodPatch, http.MethodHead, http.MethodOptions} {
		req, _ := http.NewRequest(m, "http://wake/v1/seen", strings.NewReader(seenBody(okSeen)))
		resp, err := hc.Do(req)
		if err != nil {
			t.Fatalf("%s: %v", m, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusMethodNotAllowed {
			t.Errorf("%s: %d", m, resp.StatusCode)
		}
	}
	for _, p := range []string{"/v1/seen?x=1", "/v1/seen/", "/v1/Seen", "/v1//seen"} {
		if status, _ := post(t, hc, p, seenBody(okSeen)); status != http.StatusNotFound {
			t.Errorf("%s: %d", p, status)
		}
	}
	if got := h.reports(); len(got) != 0 {
		t.Fatalf("the handler was told %+v", got)
	}
}

// A principal of many escaped characters whose body passes 1 KiB: the client
// gets no answer and the handler is not told; one byte less is recorded.
func TestSeen_EscapedBodyAboveOneKiB(t *testing.T) {
	h := &seenHandler{}
	c := NewClient(serve(t, os.Getuid(), h))
	// '<' is written < by encoding/json: six bytes each.
	fixed := len(seenBody(Seen{Iss: "i", Sub: "", Email: "a@b"}))
	n := (maxSeen - fixed) / 6
	fits := Seen{Iss: "i", Sub: strings.Repeat("<", n), Email: "a@b"}
	over := Seen{Iss: "i", Sub: strings.Repeat("<", n+1), Email: "a@b"}
	if err := c.Seen(context.Background(), fits); err != nil {
		t.Fatalf("%d escaped bytes: %v", n, err)
	}
	if err := c.Seen(context.Background(), over); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("%d escaped bytes: %v", n+1, err)
	}
	if got := h.reports(); len(got) != 1 || got[0] != fits {
		t.Fatalf("the handler was told %d reports", len(got))
	}
}

// The handler's context ends no later than SeenBound.
func TestSeen_HandlerDeadline(t *testing.T) {
	h := &deadlineHandler{left: make(chan time.Duration, 1)}
	if err := NewClient(serve(t, os.Getuid(), h)).Seen(context.Background(), okSeen); err != nil {
		t.Fatal(err)
	}
	if left := <-h.left; left <= 0 || left > SeenBound {
		t.Fatalf("the handler had %v", left)
	}
}

// A handler that returns just inside the bound is recorded.
func TestSeen_JustInsideTheBound(t *testing.T) {
	if testing.Short() {
		t.Skip("waits most of SeenBound")
	}
	h := &seenHandler{block: make(chan struct{})}
	go func() { time.Sleep(SeenBound - 500*time.Millisecond); close(h.block) }()
	if err := NewClient(serve(t, os.Getuid(), h)).Seen(context.Background(), okSeen); err != nil {
		t.Fatalf("a handler within the bound: %v", err)
	}
}

// A change naming neither or both of sub and email, in every combination of
// an empty and a present member, never reaches the handler.
func TestMember_SubAndEmailCombinations(t *testing.T) {
	h := &memberHandler{}
	hc := rawClient(serve(t, os.Getuid(), h))
	for name, c := range map[string]struct{ sub, email string }{
		"both":            {"s", "a@b"},
		"neither":         {"", ""},
		"bad e-mail only": {"", "A@b"},
		"bad sub, e-mail": {"s\n", "a@b"},
	} {
		m := okChange
		m.Sub, m.Email = c.sub, c.email
		if status, got := post(t, hc, "/v1/member", memberEmailBody(m)); status != http.StatusBadRequest {
			t.Errorf("%s: %d %s", name, status, got)
		}
	}
	// Neither, with the email member absent.
	m := okChange
	m.Sub = ""
	if status, _ := post(t, hc, "/v1/member", memberBody(m)); status != http.StatusBadRequest {
		t.Errorf("no sub, no email member: %d", status)
	}
	if got := h.calls(); len(got) != 0 {
		t.Fatalf("the handler was told %+v", got)
	}
}
