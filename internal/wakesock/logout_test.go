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

const okBrowser = "AAECAwQFBgcICQoLDA0ODw"

// logOutHandler is handler with the dashboard's log-out record.
type logOutHandler struct {
	handler
	lmu  sync.Mutex
	told []LogOut
	err  error
}

func (h *logOutHandler) LogOut(_ context.Context, l LogOut) error {
	h.lmu.Lock()
	defer h.lmu.Unlock()
	h.told = append(h.told, l)
	return h.err
}

func (h *logOutHandler) set(err error) {
	h.lmu.Lock()
	defer h.lmu.Unlock()
	h.err = err
}

func (h *logOutHandler) calls() []LogOut {
	h.lmu.Lock()
	defer h.lmu.Unlock()
	return append([]LogOut(nil), h.told...)
}

var okLogOut = LogOut{Iss: "https://issuer.example.test", Sub: "user-1", Browser: okBrowser, NotBefore: 1700000001}

// The log-out reaches the handler as sent; the handler's result is 204, 409
// full, 409 not_member or 503, which the client reads as nil, ErrFull,
// ErrNotMember and ErrUnavailable. Nothing of the handler's error crosses.
func TestLogOut_AnswersAndErrors(t *testing.T) {
	h := &logOutHandler{}
	path := serve(t, os.Getuid(), h)
	c := NewClient(path)
	ctx := context.Background()
	if err := c.LogOut(ctx, okLogOut); err != nil {
		t.Fatal(err)
	}
	every := okLogOut
	every.Browser = ""
	if err := c.LogOut(ctx, every); err != nil {
		t.Fatalf("every browser: %v", err)
	}
	if got := h.calls(); len(got) != 2 || got[0] != okLogOut || got[1] != every {
		t.Fatalf("the handler was told %+v", got)
	}
	hc := rawClient(path)
	body := `{"iss":"https://issuer.example.test","sub":"user-1","browser":"` + okBrowser + `","not_before":1700000001}`
	for name, c2 := range map[string]struct {
		err    error
		want   error
		status int
		code   string
	}{
		"full":              {ErrFull, ErrFull, http.StatusConflict, "full"},
		"a wrapped full":    {errors.Join(errors.New("MARKER"), ErrFull), ErrFull, http.StatusConflict, "full"},
		"not a member":      {ErrNotMember, ErrNotMember, http.StatusConflict, "not_member"},
		"a wrapped member":  {errors.Join(errors.New("MARKER"), ErrNotMember), ErrNotMember, http.StatusConflict, "not_member"},
		"any other error":   {errors.New("MARKER"), ErrUnavailable, http.StatusServiceUnavailable, "unavailable"},
		"the context's end": {context.DeadlineExceeded, ErrUnavailable, http.StatusServiceUnavailable, "unavailable"},
	} {
		h.set(c2.err)
		if err := c.LogOut(ctx, okLogOut); !errors.Is(err, c2.want) || strings.Contains(err.Error(), "MARKER") {
			t.Errorf("%s: client %v, want %v", name, err, c2.want)
		}
		for _, other := range []error{ErrFull, ErrNotMember, ErrUnavailable} {
			if other != c2.want && errors.Is(c.LogOut(ctx, okLogOut), other) {
				t.Errorf("%s: client also %v", name, other)
			}
		}
		if status, got := post(t, hc, "/v1/logout", body); status != c2.status || got != `{"code":"`+c2.code+`"}` {
			t.Errorf("%s: listener %d %s", name, status, got)
		}
	}
}

// A body outside the form is refused by the listener before the handler: 400.
func TestLogOut_StrictBody(t *testing.T) {
	h := &logOutHandler{}
	path := serve(t, os.Getuid(), h)
	hc := rawClient(path)
	obj := func(iss, sub, browser, nb string) string {
		return `{"iss":` + strconv.Quote(iss) + `,"sub":` + strconv.Quote(sub) + `,"browser":` + strconv.Quote(browser) + `,"not_before":` + nb + `}`
	}
	good := obj("i", "s", okBrowser, "1")
	if status, got := post(t, hc, "/v1/logout", good); status != http.StatusNoContent {
		t.Fatalf("control: %d %s", status, got)
	}
	if status, _ := post(t, hc, "/v1/logout", obj(strings.Repeat("i", 255), strings.Repeat("~", 255), "", "1")); status != http.StatusNoContent {
		t.Fatalf("control at the bounds: %d", status)
	}
	h.lmu.Lock()
	h.told = nil
	h.lmu.Unlock()
	for name, body := range map[string]string{
		"empty":            ``,
		"empty object":     `{}`,
		"array":            `[1]`,
		"unknown member":   good[:len(good)-1] + `,"x":1}`,
		"missing member":   `{"iss":"i","sub":"s","not_before":1}`,
		"two objects":      good + ` {}`,
		"trailing garbage": good + `x`,
		"empty iss":        obj("", "s", okBrowser, "1"),
		"empty sub":        obj("i", "", okBrowser, "1"),
		"iss of 256":       obj(strings.Repeat("i", 256), "s", okBrowser, "1"),
		"control in sub":   obj("i", "s\n", okBrowser, "1"),
		"non-ASCII sub":    obj("i", "sé", okBrowser, "1"),
		"browser of 21":    obj("i", "s", okBrowser[1:], "1"),
		"browser of 23":    obj("i", "s", okBrowser+"A", "1"),
		"browser with +":   obj("i", "s", "+"+okBrowser[1:], "1"),
		"not_before 0":     obj("i", "s", okBrowser, "0"),
		"not_before < 0":   obj("i", "s", okBrowser, "-1"),
		"not_before text":  obj("i", "s", okBrowser, `"1"`),
		"not_before frac":  obj("i", "s", okBrowser, "1.5"),
		"oversize":         obj("i", "s", okBrowser, "1") + strings.Repeat(" ", maxBody),
	} {
		if status, got := post(t, hc, "/v1/logout", body); status != http.StatusBadRequest {
			t.Errorf("%s: %d %s", name, status, got)
		}
	}
	if resp, err := hc.Get("http://wake/v1/logout"); err != nil || resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("GET: %v %v", resp, err)
	}
	if got := h.calls(); len(got) != 0 {
		t.Errorf("the handler was told %d log-outs outside the form", len(got))
	}
}

// Control: a handler without the log-out (an older daemon) answers it 404 and
// the client reports no answer; a client without a socket sends nothing; a
// peer of another uid is not answered.
func TestLogOut_NotOffered(t *testing.T) {
	c := NewClient(serve(t, os.Getuid(), &handler{}))
	if err := c.LogOut(context.Background(), okLogOut); !errors.Is(err, ErrUnavailable) {
		t.Errorf("no LogOutHandler: %v", err)
	}
	if status, _ := post(t, rawClient(serve(t, os.Getuid(), &handler{})), "/v1/logout", `{}`); status != http.StatusNotFound {
		t.Errorf("no LogOutHandler: %d, want 404", status)
	}
	if err := NewClient(sockPath(t)).LogOut(context.Background(), okLogOut); !errors.Is(err, ErrUnavailable) {
		t.Errorf("no socket: %v", err)
	}
	h := &logOutHandler{}
	if err := NewClient(serve(t, os.Getuid()+1, h)).LogOut(context.Background(), okLogOut); !errors.Is(err, ErrUnavailable) || len(h.calls()) != 0 {
		t.Errorf("another uid: %v, told %d", err, len(h.calls()))
	}
}

// not_before at most the longest session and a minute ahead of now: further
// is 400, the handler untold.
func TestLogOut_NotFarAhead(t *testing.T) {
	h := &logOutHandler{}
	hc := rawClient(serve(t, os.Getuid(), h))
	body := func(nb int64) string {
		return `{"iss":"i","sub":"s","browser":"","not_before":` + strconv.FormatInt(nb, 10) + `}`
	}
	now := time.Now().Unix()
	if status, got := post(t, hc, "/v1/logout", body(now+logOutAhead-5)); status != http.StatusNoContent {
		t.Fatalf("control, within the bound: %d %s", status, got)
	}
	if status, got := post(t, hc, "/v1/logout", body(now+logOutAhead+60)); status != http.StatusBadRequest || got != `{"code":"bad_request"}` {
		t.Fatalf("far ahead: %d %s", status, got)
	}
	if got := h.calls(); len(got) != 1 {
		t.Fatalf("the handler was told %+v", got)
	}
}
