package wakesock

import (
	"context"
	"errors"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
)

// fnHandler is handler with the function runtimes' calls.
type fnHandler struct {
	handler
	fmu     sync.Mutex
	fnWakes []string
	fnIdles [][]string
	fnWake  error
}

func (h *fnHandler) WakeFn(_ context.Context, ref string) error {
	h.fmu.Lock()
	defer h.fmu.Unlock()
	h.fnWakes = append(h.fnWakes, ref)
	return h.fnWake
}

func (h *fnHandler) IdleFn(_ context.Context, refs []string) {
	h.fmu.Lock()
	defer h.fmu.Unlock()
	h.fnIdles = append(h.fnIdles, refs)
}

// A runtime's wake reaches WakeFn alone, with the same answers as a wake;
// the idle report's "fn" list reaches IdleFn and its "refs" Idle. Control:
// a handler without the functions' calls answers wake-fn 404 and is told
// nothing of "fn"; a bad ref in "fn" refuses the whole report.
func TestServe_WakeFnAndIdleFn(t *testing.T) {
	h := &fnHandler{}
	path := serve(t, os.Getuid(), h)
	c := NewClient(path)
	ctx := context.Background()
	if err := c.WakeFn(ctx, ref1); err != nil {
		t.Fatal(err)
	}
	h.fnWake = ErrBusy
	if err := c.WakeFn(ctx, ref1); !errors.Is(err, ErrBusy) {
		t.Errorf("busy: %v", err)
	}
	if wakes, _ := h.calls(); wakes != 0 || len(h.fnWakes) != 2 {
		t.Errorf("wakes %d, runtime wakes %v", wakes, h.fnWakes)
	}
	if err := c.IdleFn(ctx, []string{ref1}); err != nil {
		t.Fatal(err)
	}
	if err := c.Idle(ctx, []string{ref1}); err != nil {
		t.Fatal(err)
	}
	if _, idles := h.calls(); len(h.fnIdles) != 1 || !slices.Equal(h.fnIdles[0], []string{ref1}) || len(idles) != 2 || len(idles[1]) != 1 {
		t.Errorf("idle: runtimes %v, projects %v", h.fnIdles, idles)
	}
	rc := rawClient(path)
	if code, _ := post(t, rc, "/v1/idle", `{"refs":[],"fn":["NOT-A-REF"]}`); code != 400 {
		t.Errorf("a bad ref in fn: %d", code)
	}

	plain := &handler{}
	pc := rawClient(serve(t, os.Getuid(), plain))
	if code, _ := post(t, pc, "/v1/wake-fn/"+ref1, ""); code != 404 {
		t.Errorf("wake-fn without the functions' calls: %d", code)
	}
	if code, _ := post(t, pc, "/v1/idle", `{"refs":["`+ref1+`"],"fn":["`+ref1+`"]}`); code != 204 {
		t.Errorf("idle with fn to a plain handler: %d", code)
	}
	if wakes, idles := plain.calls(); wakes != 0 || len(idles) != 1 {
		t.Errorf("plain handler: %d wakes, %v", wakes, idles)
	}
}

// The "fn" list has the bound of "refs" on both halves: the client sends no
// longer one and the socket refuses one, telling the handler nothing.
// Control: a list at the bound is taken.
func TestIdleFn_Bounded(t *testing.T) {
	h := &fnHandler{}
	path := serve(t, os.Getuid(), h)
	c := NewClient(path)
	ctx := context.Background()
	refs := make([]string, MaxIdleRefs+1)
	for i := range refs {
		refs[i] = ref1
	}
	if err := c.IdleFn(ctx, refs); err == nil {
		t.Error("the client sent a list over the bound")
	}
	over := `{"refs":[],"fn":["` + strings.Join(refs, `","`) + `"]}`
	if code, _ := post(t, rawClient(path), "/v1/idle", over); code != 400 {
		t.Errorf("a list over the bound: %d", code)
	}
	h.fmu.Lock()
	told := len(h.fnIdles)
	h.fmu.Unlock()
	if told != 0 {
		t.Fatalf("the handler was told of %d refused reports", told)
	}
	if err := c.IdleFn(ctx, refs[:MaxIdleRefs]); err != nil {
		t.Errorf("control: a list at the bound: %v", err)
	}
	h.fmu.Lock()
	defer h.fmu.Unlock()
	if len(h.fnIdles) != 1 || len(h.fnIdles[0]) != MaxIdleRefs {
		t.Errorf("control: the handler got %d reports", len(h.fnIdles))
	}
}
