package store

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/svccfg"
)

func fn(slug string, v int64) *Function {
	return &Function{Slug: slug, Version: v, VerifyJWT: true, SHA256: strings.Repeat("ab", 32), Bytes: 10}
}

// Versions only go up; a new name past FnMax is refused while a known one is
// deployed; the list holds each name's newest; a delete takes every version.
func TestFunctions_VersionsCapListDelete(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	r := newActive(t, s, 1)
	first := fn("a", 1)
	must(t, s.PutFunction(ctx, r, first))
	if first.CreatedAt.IsZero() || time.Since(first.CreatedAt) > time.Minute {
		t.Errorf("created_at %v", first.CreatedAt)
	}
	must(t, s.PutFunction(ctx, r, fn("a", 2)))
	for _, v := range []int64{1, 2} {
		if err := s.PutFunction(ctx, r, fn("a", v)); !errors.Is(err, ErrConflict) {
			t.Errorf("version %d again: %v", v, err)
		}
	}
	if v, err := s.NextFunctionVersion(ctx, r, "a"); err != nil || v != 3 {
		t.Errorf("next version %d, %v", v, err)
	}
	for i := 1; i < svccfg.FnMax; i++ {
		must(t, s.PutFunction(ctx, r, fn("b"+strings.Repeat("x", i), 1)))
	}
	if err := s.PutFunction(ctx, r, fn("c", 1)); !errors.Is(err, ErrConflict) {
		t.Errorf("one past the cap: %v", err)
	}
	must(t, s.PutFunction(ctx, r, fn("a", 3))) // control: a known name at the cap
	fs, err := s.ListFunctions(ctx, r)
	if err != nil || len(fs) != svccfg.FnMax || fs[0].Slug != "a" || fs[0].Version != 3 {
		t.Fatalf("list: %d, first %+v, %v", len(fs), fs[0], err)
	}
	must(t, s.DeleteFunction(ctx, r, "a"))
	if err := s.DeleteFunction(ctx, r, "a"); !errors.Is(err, ErrNotFound) {
		t.Errorf("second delete: %v", err)
	}
	if v, _ := s.NextFunctionVersion(ctx, r, "a"); v != 1 {
		t.Errorf("next version after a delete %d", v)
	}
	if err := s.PutFunction(ctx, ref(99), fn("a", 1)); !errors.Is(err, ErrNotFound) {
		t.Errorf("no such project: %v", err)
	}
}
