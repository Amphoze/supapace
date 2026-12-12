package fleet

import (
	"context"
	"errors"
	"testing"
)

// A release signed by a node declared lost is not published, though it
// names a node that is not: a lost node hands nothing on. Control: the same
// release before the declaration is.
func TestPublish_ReleaseSignedByALostNode(t *testing.T) {
	for _, declared := range []bool{false, true} {
		w := newWorld(t)
		rel := w.release("b", 1, "a", w.at(w.claim("b", 1, KindCreate, Hash{})))
		if declared {
			w.at(w.lost("b"))
		}
		out, _, err := w.l.Publish(context.Background(), rel)
		switch {
		case declared && !errors.Is(err, ErrNotPublished):
			t.Errorf("published for a lost signer: %v %v", out, err)
		case !declared && (err != nil || out != Won):
			t.Errorf("control: %v %v", out, err)
		}
	}
}
