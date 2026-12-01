package store

import (
	"context"
	"testing"
	"time"
)

func TestReadOnlySince_ReadsWhatWasSet(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	r := newActive(t, s, 1)
	if at, err := s.ReadOnlySince(ctx, r); err != nil || at != nil {
		t.Fatalf("a fresh project: %v %v", at, err)
	}
	want := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	must(t, s.SetReadOnlySince(ctx, r, &want))
	if at, err := s.ReadOnlySince(ctx, r); err != nil || at == nil || !at.Equal(want) {
		t.Fatalf("after the set: %v %v", at, err)
	}
	must(t, s.SetReadOnlySince(ctx, r, nil))
	if at, err := s.ReadOnlySince(ctx, r); err != nil || at != nil {
		t.Fatalf("after the clear: %v %v", at, err)
	}
	_, err := s.ReadOnlySince(ctx, ref(9))
	wantErr(t, err, ErrNotFound)
}
