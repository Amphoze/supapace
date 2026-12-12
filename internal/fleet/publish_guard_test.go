package fleet

import (
	"context"
	"errors"
	"testing"
)

// A release over a valid tombstone of its epoch is not published: it would
// make the tombstone invalid and let the next epoch claim a deleted project.
// Control: the same release without the tombstone is.
func TestPublish_NoReleaseOverATombstone(t *testing.T) {
	ctx := context.Background()
	for _, deleted := range []bool{false, true} {
		w := newWorld(t)
		c := w.at(w.claim("a", 1, KindCreate, Hash{}))
		tk := ProjectKey(TypeTomb, ref, 1)
		if deleted {
			w.at(w.token("a", Object{Type: TypeTomb, Epoch: 1, Auth: HashOf(c)}))
		}
		out, _, err := w.l.Publish(ctx, w.release("a", 1, "b", c))
		if !deleted {
			if err != nil || out != Won {
				t.Errorf("control: %v %v", out, err)
			}
			continue
		}
		if !errors.Is(err, ErrNotPublished) {
			t.Errorf("a release over a tombstone was published: %v %v", out, err)
		}
		if v := w.read(tk); v.State != Valid {
			t.Errorf("the tombstone after the refused release: %v %s", v.State, v.Reason)
		}
	}
}

// Nothing past MaxClaimEpoch is published, though the rule finds it valid.
// Control: the claim at the ceiling is.
func TestPublish_NothingPastTheCeiling(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	c := w.chain(MaxClaimEpoch - 1)
	owner, other := "b", "a" // MaxClaimEpoch-1 is even: b owns it
	r := w.at(w.release(owner, MaxClaimEpoch-1, other, c))
	top := w.claim(other, MaxClaimEpoch, KindMove, HashOf(r))
	if out, _, err := w.l.Publish(ctx, top); err != nil || out != Won {
		t.Fatalf("control: the claim at the ceiling: %v %v", out, err)
	}
	r2 := w.at(w.release(other, MaxClaimEpoch, owner, top))
	over := w.claim(owner, MaxClaimEpoch+1, KindMove, HashOf(r2))
	if v := w.read(ProjectKey(TypeRelease, ref, MaxClaimEpoch)); v.State != Valid {
		t.Fatalf("setup: the release at the ceiling is %v %s", v.State, v.Reason)
	}
	if out, _, err := w.l.Publish(ctx, over); !errors.Is(err, ErrNotPublished) {
		t.Errorf("a claim past the ceiling was published: %v %v", out, err)
	}
}
