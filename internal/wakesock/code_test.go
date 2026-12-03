package wakesock

import (
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"
)

const (
	okCode     = "c0de.ABC-123_~"
	okVerifier = "vvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvv"
	okToken    = "aGVhZGVy.cGF5bG9hZA.c2ln"
)

// codeHandler is handler with the dashboard's code exchange.
type codeHandler struct {
	handler
	cmu   sync.Mutex
	asked [][2]string
	tok   string
	err   error
}

func (h *codeHandler) Exchange(_ context.Context, code, verifier string) (string, error) {
	h.cmu.Lock()
	defer h.cmu.Unlock()
	h.asked = append(h.asked, [2]string{code, verifier})
	return h.tok, h.err
}

// The code request reaches Exchange with the two members as sent and brings
// back its token; its refusal is ErrRefused; any other error, and a token
// that is none, is no answer. Nothing of the handler's error crosses.
func TestExchange_AnswersAndErrors(t *testing.T) {
	h := &codeHandler{tok: okToken}
	c := NewClient(serve(t, os.Getuid(), h))
	ctx := context.Background()
	if tok, err := c.Exchange(ctx, okCode, okVerifier); err != nil || tok != okToken {
		t.Fatalf("%q, %v", tok, err)
	}
	if len(h.asked) != 1 || h.asked[0] != [2]string{okCode, okVerifier} {
		t.Fatalf("the handler was asked %v", h.asked)
	}
	for name, c2 := range map[string]struct {
		tok  string
		err  error
		want error
	}{
		"refused":                {"", ErrRefused, ErrRefused},
		"a wrapped refusal":      {"", errors.Join(errors.New("MARKER"), ErrRefused), ErrRefused},
		"any other error":        {"", errors.New("MARKER"), ErrUnavailable},
		"a token with an error":  {okToken, errors.New("MARKER"), ErrUnavailable},
		"an empty token":         {"", nil, ErrUnavailable},
		"a token of two parts":   {"a.b", nil, ErrUnavailable},
		"a token with a space":   {"a.b.c d", nil, ErrUnavailable},
		"a token over the bound": {strings.Repeat("a", MaxIDToken) + ".b.c", nil, ErrUnavailable},
	} {
		h.cmu.Lock()
		h.tok, h.err = c2.tok, c2.err
		h.cmu.Unlock()
		tok, err := c.Exchange(ctx, okCode, okVerifier)
		if tok != "" || !errors.Is(err, c2.want) || err != nil && strings.Contains(err.Error(), "MARKER") {
			t.Errorf("%s: %q, %v; want %v", name, tok, err, c2.want)
		}
	}
}

// A code or a verifier outside its form is refused by the client before it
// is sent, and by the listener before the handler: 400, the handler not told.
func TestExchange_FormsOnBothSides(t *testing.T) {
	h := &codeHandler{tok: okToken}
	path := serve(t, os.Getuid(), h)
	c := NewClient(path)
	bad := [][2]string{{"", okVerifier}, {"a b", okVerifier}, {"a\x00b", okVerifier}, {strings.Repeat("a", MaxCode+1), okVerifier},
		{okCode, ""}, {okCode, okVerifier[1:]}, {okCode, strings.Repeat("v", 129)}, {okCode, okVerifier[1:] + "/"}}
	for _, b := range bad {
		if tok, err := c.Exchange(context.Background(), b[0], b[1]); tok != "" || !errors.Is(err, ErrRefused) {
			t.Errorf("client, %q %q: %q, %v", b[0], b[1], tok, err)
		}
	}
	hc := rawClient(path)
	for _, body := range []string{``, `{}`, `{"code":"a b","verifier":"` + okVerifier + `"}`, `{"code":"` + okCode + `","verifier":"short"}`,
		`{"code":"` + okCode + `","verifier":"` + okVerifier + `","token_url":"https://elsewhere.example.test/token"}`,
		`{"code":"` + okCode + `","verifier":"` + okVerifier + `"} {}`, `[1]`} {
		resp, err := hc.Post("http://wake/v1/code", "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest || strings.Contains(string(b), okToken) {
			t.Errorf("listener, body %q: %d %s", body, resp.StatusCode, b)
		}
	}
	if resp, err := hc.Get("http://wake/v1/code"); err != nil || resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("GET: %v %v", resp, err)
	}
	if len(h.asked) != 0 {
		t.Errorf("the handler was asked %d times for requests outside the form", len(h.asked))
	}
}

// Control: a handler without the exchange answers the code request 404 and
// the client reports no answer; a client without a socket sends nothing.
func TestExchange_NotOffered(t *testing.T) {
	c := NewClient(serve(t, os.Getuid(), &handler{}))
	if tok, err := c.Exchange(context.Background(), okCode, okVerifier); tok != "" || !errors.Is(err, ErrUnavailable) {
		t.Errorf("no CodeHandler: %q, %v", tok, err)
	}
	if tok, err := NewClient(sockPath(t)).Exchange(context.Background(), okCode, okVerifier); tok != "" || !errors.Is(err, ErrUnavailable) {
		t.Errorf("no socket: %q, %v", tok, err)
	}
}

// The listener itself keeps the handler's words and a token that is none on
// its side, whatever the client would make of them: read with a raw client,
// a refusal is 502 and anything else 504, each with its fixed code and not a
// byte of the handler's error or of the token.
func TestExchange_ListenerWritesNothingOfTheHandler(t *testing.T) {
	h := &codeHandler{}
	hc := rawClient(serve(t, os.Getuid(), h))
	body := `{"code":"` + okCode + `","verifier":"` + okVerifier + `"}`
	long := strings.Repeat("a", MaxIDToken) + ".b.c"
	for name, c := range map[string]struct {
		tok    string
		err    error
		status int
		code   string
	}{
		"a refusal with the issuer's words": {"", errors.Join(errors.New("MARKER"), ErrRefused), http.StatusBadGateway, "refused"},
		"another error":                     {"", errors.New("MARKER"), http.StatusGatewayTimeout, "failed"},
		"a token of two parts":              {"MARKER.b", nil, http.StatusGatewayTimeout, "failed"},
		"a token with a space":              {"MARKER.b.c d", nil, http.StatusGatewayTimeout, "failed"},
		"a token over the bound":            {long, nil, http.StatusGatewayTimeout, "failed"},
	} {
		h.cmu.Lock()
		h.tok, h.err = c.tok, c.err
		h.cmu.Unlock()
		status, got := post(t, hc, "/v1/code", body)
		if status != c.status || !strings.Contains(got, `"`+c.code+`"`) || strings.Contains(got, "MARKER") || strings.Contains(got, long[:64]) {
			t.Errorf("%s: %d %.200s", name, status, got)
		}
	}
	// Control: a token in its form is written.
	h.cmu.Lock()
	h.tok, h.err = okToken, nil
	h.cmu.Unlock()
	if status, got := post(t, hc, "/v1/code", body); status != http.StatusOK || !strings.Contains(got, okToken) {
		t.Errorf("control: %d %s", status, got)
	}
}
