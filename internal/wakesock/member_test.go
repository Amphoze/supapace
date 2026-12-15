package wakesock

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// memberHandler is handler with the dashboard's member change.
type memberHandler struct {
	handler
	mmu   sync.Mutex
	told  []MemberChange
	res   MemberResult
	err   error
	block chan struct{}
}

func (h *memberHandler) ChangeMember(ctx context.Context, c MemberChange) (MemberResult, error) {
	h.mmu.Lock()
	h.told = append(h.told, c)
	res, err, block := h.res, h.err, h.block
	h.mmu.Unlock()
	if block != nil {
		select {
		case <-block:
		case <-ctx.Done():
			return MemberResult{}, ctx.Err()
		}
	}
	return res, err
}

func (h *memberHandler) set(res MemberResult, err error) {
	h.mmu.Lock()
	defer h.mmu.Unlock()
	h.res, h.err = res, err
}

func (h *memberHandler) calls() []MemberChange {
	h.mmu.Lock()
	defer h.mmu.Unlock()
	return append([]MemberChange(nil), h.told...)
}

var okChange = MemberChange{ActorIss: "https://issuer.example.test", ActorSub: "admin-1", Ref: ref1,
	Iss: "https://issuer.example.test", Sub: "user-1", Role: "developer"}

func memberBody(c MemberChange) string {
	return `{"actor_iss":` + strconv.Quote(c.ActorIss) + `,"actor_sub":` + strconv.Quote(c.ActorSub) + `,"ref":` + strconv.Quote(c.Ref) +
		`,"iss":` + strconv.Quote(c.Iss) + `,"sub":` + strconv.Quote(c.Sub) + `,"role":` + strconv.Quote(c.Role) + `}`
}

// The change reaches the handler as sent; every result crosses as it is, every
// error as its status and code, which the client reads back as the same error.
// Nothing of the handler's error crosses.
func TestMember_AnswersAndErrors(t *testing.T) {
	h := &memberHandler{}
	path := serve(t, os.Getuid(), h)
	c := NewClient(path)
	ctx := context.Background()
	for _, r := range []string{"granted", "changed", "removed", "unchanged"} {
		for _, inForce := range []bool{true, false} {
			want := MemberResult{Result: r, InForce: inForce}
			h.set(want, nil)
			if got, err := c.ChangeMember(ctx, okChange); err != nil || got != want {
				t.Errorf("%+v: %+v %v", want, got, err)
			}
		}
	}
	remove := okChange
	remove.Role, remove.Iss = "", ""
	if _, err := c.ChangeMember(ctx, remove); err != nil {
		t.Fatalf("a removal under the current issuer: %v", err)
	}
	if got := h.calls(); got[0] != okChange || got[len(got)-1] != remove {
		t.Fatalf("the handler was told %+v", got)
	}
	// A key kept crosses, in force or not; only then is key_kept in the answer.
	for _, inForce := range []bool{true, false} {
		want := MemberResult{Result: "removed", InForce: inForce, KeyKept: true}
		h.set(want, nil)
		if got, err := c.ChangeMember(ctx, okChange); err != nil || got != want {
			t.Errorf("%+v: %+v %v", want, got, err)
		}
	}
	hc := rawClient(path)
	h.set(MemberResult{Result: "removed", InForce: true, KeyKept: true}, nil)
	if status, got := post(t, hc, "/v1/member", memberBody(okChange)); status != http.StatusOK || got != `{"result":"removed","in_force":true,"key_kept":true}`+"\n" {
		t.Errorf("listener, key kept: %d %q", status, got)
	}
	h.set(MemberResult{Result: "granted", InForce: true}, nil)
	if status, got := post(t, hc, "/v1/member", memberBody(okChange)); status != http.StatusOK || got != `{"result":"granted","in_force":true}`+"\n" {
		t.Errorf("listener: %d %q", status, got)
	}
	for name, c2 := range map[string]struct {
		res    MemberResult
		err    error
		want   error
		status int
		code   string
	}{
		"not admin":         {err: ErrNotAdmin, want: ErrNotAdmin, status: http.StatusForbidden, code: "not_admin"},
		"no project":        {err: ErrNoProject, want: ErrNoProject, status: http.StatusNotFound, code: "no_project"},
		"not member":        {err: ErrNotMember, want: ErrNotMember, status: http.StatusNotFound, code: "not_member"},
		"busy":              {err: ErrBusy, want: ErrBusy, status: http.StatusConflict, code: "busy"},
		"containment":       {err: ErrContainment, want: ErrContainment, status: http.StatusServiceUnavailable, code: "containment"},
		"wrapped":           {err: errors.Join(errors.New("MARKER"), ErrNotAdmin), want: ErrNotAdmin, status: http.StatusForbidden, code: "not_admin"},
		"any other error":   {err: errors.New("MARKER"), want: ErrUnavailable, status: http.StatusServiceUnavailable, code: "unavailable"},
		"the context's end": {err: context.DeadlineExceeded, want: ErrUnavailable, status: http.StatusServiceUnavailable, code: "unavailable"},
		"unknown result":    {res: MemberResult{Result: "MARKER"}, want: ErrUnavailable, status: http.StatusServiceUnavailable, code: "unavailable"},
		"empty result":      {want: ErrUnavailable, status: http.StatusServiceUnavailable, code: "unavailable"},
	} {
		h.set(c2.res, c2.err)
		got, err := c.ChangeMember(ctx, okChange)
		if !errors.Is(err, c2.want) || strings.Contains(err.Error(), "MARKER") || got != (MemberResult{}) {
			t.Errorf("%s: client %+v %v, want %v", name, got, err, c2.want)
		}
		for _, other := range []error{ErrNotAdmin, ErrNoProject, ErrNotMember, ErrBusy, ErrContainment, ErrUnavailable} {
			if other != c2.want && errors.Is(err, other) {
				t.Errorf("%s: client also %v", name, other)
			}
		}
		if status, got := post(t, hc, "/v1/member", memberBody(okChange)); status != c2.status || got != `{"code":"`+c2.code+`"}` {
			t.Errorf("%s: listener %d %s", name, status, got)
		}
	}
}

// The client reads only the exact answers: a status with another code, or a
// 200 with a result outside the four, is no answer.
func TestMember_ClientReadsExactAnswers(t *testing.T) {
	for name, a := range map[string]struct {
		status int
		body   string
	}{
		"403 other":          {403, `{"code":"no_project"}`},
		"404 other":          {404, `{"code":"not_admin"}`},
		"404 not found":      {404, `{"code":"not_found"}`},
		"409 other":          {409, `{"code":"full"}`},
		"503 other":          {503, `{"code":"busy"}`},
		"200 bad result":     {200, `{"result":"x","in_force":true}`},
		"200 no in_force":    {200, `{"result":"granted"}`},
		"200 extra member":   {200, `{"result":"granted","in_force":true,"x":1}`},
		"200 key_kept false": {200, `{"result":"removed","in_force":true,"key_kept":false}`},
		"200 key_kept text":  {200, `{"result":"removed","in_force":true,"key_kept":"true"}`},
		"200 key_kept and x": {200, `{"result":"removed","in_force":true,"key_kept":true,"x":1}`},
		"200 key_kept alone": {200, `{"result":"removed","key_kept":true,"x":1}`},
		"200 db empty":       {200, `{"result":"removed","in_force":true,"db_still_valid":""}`},
		"200 db not text":    {200, `{"result":"removed","in_force":true,"db_still_valid":true}`},
		"200 db control":     {200, `{"result":"removed","in_force":true,"db_still_valid":"a\nb"}`},
		"200 db and x":       {200, `{"result":"removed","in_force":true,"db_still_valid":"a","x":1}`},
		"200 not JSON":       {200, `granted`},
		"400":                {400, `{"code":"bad_request"}`},
	} {
		path := sockPath(t)
		srv := fakeListener(t, path, a.status, a.body)
		got, err := NewClient(path).ChangeMember(context.Background(), okChange)
		if !errors.Is(err, ErrUnavailable) || got != (MemberResult{}) {
			t.Errorf("%s: %+v %v", name, got, err)
		}
		srv.Close()
	}
}

// A body outside the form is refused by the listener before the handler: 400.
func TestMember_StrictBody(t *testing.T) {
	h := &memberHandler{}
	h.set(MemberResult{Result: "granted", InForce: true}, nil)
	hc := rawClient(serve(t, os.Getuid(), h))
	good := memberBody(okChange)
	if status, got := post(t, hc, "/v1/member", good); status != http.StatusOK {
		t.Fatalf("control: %d %s", status, got)
	}
	long := strings.Repeat("~", 255)
	for _, role := range []string{"owner", "developer", "read_only", ""} {
		edge := MemberChange{ActorIss: long, ActorSub: " ", Ref: ref1, Iss: "", Sub: long, Role: role}
		if status, got := post(t, hc, "/v1/member", memberBody(edge)); status != http.StatusOK {
			t.Fatalf("control at the bounds, role %q: %d %s", role, status, got)
		}
	}
	h.mmu.Lock()
	h.told = nil
	h.mmu.Unlock()
	with := func(f func(c *MemberChange)) string { c := okChange; f(&c); return memberBody(c) }
	for name, body := range map[string]string{
		"empty":             ``,
		"empty object":      `{}`,
		"array":             `[1]`,
		"null":              `null`,
		"unknown member":    good[:len(good)-1] + `,"x":"1"}`,
		"repeated member":   good[:len(good)-1] + `,"sub":"user-2"}`,
		"case variant":      strings.Replace(good, `"sub"`, `"Sub"`, 1),
		"missing role":      strings.Replace(good, `,"role":"developer"`, ``, 1),
		"missing iss":       strings.Replace(good, `,"iss":"https://issuer.example.test"`, ``, 1),
		"number role":       strings.Replace(good, `"role":"developer"`, `"role":1`, 1),
		"null role":         strings.Replace(good, `"role":"developer"`, `"role":null`, 1),
		"two objects":       good + ` {}`,
		"trailing garbage":  good + `x`,
		"empty actor_iss":   with(func(c *MemberChange) { c.ActorIss = "" }),
		"empty actor_sub":   with(func(c *MemberChange) { c.ActorSub = "" }),
		"empty sub":         with(func(c *MemberChange) { c.Sub = "" }),
		"sub of 256":        with(func(c *MemberChange) { c.Sub = long + "~" }),
		"iss of 256":        with(func(c *MemberChange) { c.Iss = long + "~" }),
		"actor_sub of 256":  with(func(c *MemberChange) { c.ActorSub = long + "~" }),
		"control in sub":    with(func(c *MemberChange) { c.Sub = "s\n" }),
		"non-ASCII actor":   with(func(c *MemberChange) { c.ActorSub = "sé" }),
		"bad ref":           with(func(c *MemberChange) { c.Ref = "ABCDEFGHIJ0123456789" }),
		"short ref":         with(func(c *MemberChange) { c.Ref = ref1[1:] }),
		"role none":         with(func(c *MemberChange) { c.Role = "none" }),
		"role read-only":    with(func(c *MemberChange) { c.Role = "read-only" }),
		"role Owner":        with(func(c *MemberChange) { c.Role = "Owner" }),
		"role with a space": strings.Replace(good, `"role":"developer"`, `"role":"owner "`, 1),
		"oversize":          good + strings.Repeat(" ", maxBody),
	} {
		if status, got := post(t, hc, "/v1/member", body); status != http.StatusBadRequest || got != `{"code":"bad_request"}` {
			t.Errorf("%s: %d %s", name, status, got)
		}
	}
	if resp, err := hc.Get("http://wake/v1/member"); err != nil || resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("GET: %v %v", resp, err)
	}
	if got := h.calls(); len(got) != 0 {
		t.Errorf("the handler was told %d changes outside the form", len(got))
	}
}

// Control: a handler without the member change answers it 404 and the client
// reports no answer; a client without a socket sends nothing; a peer of
// another uid is not answered.
func TestMember_NotOffered(t *testing.T) {
	c := NewClient(serve(t, os.Getuid(), &handler{}))
	if _, err := c.ChangeMember(context.Background(), okChange); !errors.Is(err, ErrUnavailable) {
		t.Errorf("no MemberHandler: %v", err)
	}
	if status, got := post(t, rawClient(serve(t, os.Getuid(), &handler{})), "/v1/member", memberBody(okChange)); status != http.StatusNotFound || got != `{"code":"not_found"}` {
		t.Errorf("no MemberHandler: %d %s, want 404", status, got)
	}
	if _, err := NewClient(sockPath(t)).ChangeMember(context.Background(), okChange); !errors.Is(err, ErrUnavailable) {
		t.Errorf("no socket: %v", err)
	}
	h := &memberHandler{}
	if _, err := NewClient(serve(t, os.Getuid()+1, h)).ChangeMember(context.Background(), okChange); !errors.Is(err, ErrUnavailable) || len(h.calls()) != 0 {
		t.Errorf("another uid: %v, told %d", err, len(h.calls()))
	}
}

// A change may take longer than a wake: the listener waits up to MemberBound
// for it, past WakeBound, and so does the client.
func TestMember_BoundIsMemberBound(t *testing.T) {
	if MemberBound != 45*time.Second || MemberBound <= WakeBound {
		t.Fatalf("MemberBound %v", MemberBound)
	}
	if testing.Short() {
		t.Skip("waits past WakeBound")
	}
	h := &memberHandler{block: make(chan struct{})}
	h.set(MemberResult{Result: "changed", InForce: true}, nil)
	c := NewClient(serve(t, os.Getuid(), h))
	time.AfterFunc(WakeBound+2*time.Second, func() { close(h.block) })
	if got, err := c.ChangeMember(context.Background(), okChange); err != nil || got.Result != "changed" {
		t.Fatalf("a change past WakeBound: %+v %v", got, err)
	}
}

// fakeListener answers every request at path with status and body.
func fakeListener(t *testing.T, path string, status int, body string) io.Closer {
	t.Helper()
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		io.WriteString(w, body)
	})}
	go srv.Serve(ln)
	return srv
}

// The caller waits past the daemon's bound and past the listener's last
// write: an answer given just inside MemberBound reaches it. The bounds are
// constants; the waits themselves are the stuck-handler tests'.
func TestMember_CallerWaitsLongerThanTheDaemon(t *testing.T) {
	if MemberWait != MemberBound+5*time.Second || MemberWait <= MemberBound+peerWindow {
		t.Fatalf("MemberWait %v, MemberBound %v, listener writes until %v", MemberWait, MemberBound, MemberBound+peerWindow)
	}
}

// The kept database password crosses on the current path, with key_kept or
// without; the path an older gateway calls never carries it, so its answer
// stays one that gateway reads (two members, or three with key_kept): a new
// daemon with an old gateway.
func TestMember_DBStillValidCrossesOnlyTheNewPath(t *testing.T) {
	h := &memberHandler{}
	path := serve(t, os.Getuid(), h)
	c := NewClient(path)
	// As long as the admin API's sentence, which is over 255 bytes.
	sv := "the database password of the postgres login of project x, which this developer knew, stays valid" + strings.Repeat(" ok", 100)
	for _, key := range []bool{false, true} {
		want := MemberResult{Result: "removed", InForce: true, KeyKept: key, DBStillValid: sv}
		h.set(want, nil)
		if got, err := c.ChangeMember(context.Background(), okChange); err != nil || got != want {
			t.Errorf("%+v: %+v %v", want, got, err)
		}
	}
	hc := rawClient(path)
	h.set(MemberResult{Result: "removed", InForce: true, KeyKept: true, DBStillValid: sv}, nil)
	if status, got := post(t, hc, "/v1/member", memberBody(okChange)); status != http.StatusOK || got != `{"result":"removed","in_force":true,"key_kept":true}`+"\n" {
		t.Errorf("the older path: %d %q", status, got)
	}
	h.set(MemberResult{Result: "removed", InForce: true, DBStillValid: sv}, nil)
	if status, got := post(t, hc, "/v1/member", memberBody(okChange)); status != http.StatusOK || got != `{"result":"removed","in_force":true}`+"\n" {
		t.Errorf("the older path: %d %q", status, got)
	}
	if status, got := post(t, hc, "/v1/member/2", memberBody(okChange)); status != http.StatusOK ||
		got != `{"result":"removed","in_force":true,"db_still_valid":"`+sv+`"}`+"\n" {
		t.Errorf("the current path: %d %q", status, got)
	}
}

// An older daemon has no current path (404 not_found): the client asks the
// older one, once, and reads its answer; nothing of a kept database password
// is claimed. A new gateway with an old daemon.
func TestMember_OlderDaemon(t *testing.T) {
	path := sockPath(t)
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var asked []string
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		asked = append(asked, r.RequestURI)
		mu.Unlock()
		if r.RequestURI != "/v1/member" {
			w.WriteHeader(404)
			io.WriteString(w, `{"code":"not_found"}`)
			return
		}
		io.WriteString(w, `{"result":"removed","in_force":true,"key_kept":true}`)
	})}
	go srv.Serve(ln)
	defer srv.Close()
	got, err := NewClient(path).ChangeMember(context.Background(), okChange)
	if want := (MemberResult{Result: "removed", InForce: true, KeyKept: true}); err != nil || got != want {
		t.Fatalf("%+v %v", got, err)
	}
	mu.Lock()
	defer mu.Unlock()
	if strings.Join(asked, " ") != "/v1/member/2 /v1/member" {
		t.Fatalf("asked %q", asked)
	}
}

// A current daemon's own 404 (no such project, no such member) is its answer,
// not an older daemon's missing path: the client does not ask the older path
// after it, so the handler is asked for one change once.
func TestMember_A404OfTheCurrentPathIsNotAskedAgain(t *testing.T) {
	for _, want := range []error{ErrNoProject, ErrNotMember} {
		h := &memberHandler{}
		c := NewClient(serve(t, os.Getuid(), h))
		h.set(MemberResult{}, want)
		if _, err := c.ChangeMember(context.Background(), okChange); !errors.Is(err, want) {
			t.Errorf("%v: %v", want, err)
		}
		if n := len(h.calls()); n != 1 {
			t.Errorf("%v: the handler was asked %d times, want once", want, n)
		}
	}
}
