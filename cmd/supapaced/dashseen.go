package main

// A dashboard sign-in report, the daemon's half: the gateway reports each
// sign-in of the dashboard issuer with the e-mail address its ID token
// carried; the daemon records the person in the directory and returns, then
// applies the person's invitations in the background, one change at a time.

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"github.com/Amphoze/supapace/internal/dashfile"
	"github.com/Amphoze/supapace/internal/pgsock"
	"github.com/Amphoze/supapace/internal/store"
	"github.com/Amphoze/supapace/internal/wakesock"
)

// seenStore is the store's side of a sign-in report (*store.Store).
type seenStore interface {
	GetDashboardIssuer(context.Context) (store.DashboardIssuer, error)
	RecordPerson(ctx context.Context, issuer, subject, email string) (changed, stored bool, err error)
	PersonByEmail(ctx context.Context, issuer, email string) (string, error)
	PersonInvites(ctx context.Context, issuer, email string) ([]store.Invite, error)
}

// inviteApplier applies one invitation (*adminapi.MemberChanger).
type inviteApplier interface {
	ApplyInvite(ctx context.Context, inv store.Invite, sub string) (string, error)
}

// seenRun is the applying run of one issuer and e-mail: the subject of the
// latest report, and whether a report came while it ran.
type seenRun struct {
	sub   string
	again bool
}

// Seen is the wake socket's sign-in report (wakesock.SeenHandler). A report
// of another issuer than the dashboard's (or with none set) is ignored. The
// person is recorded (the address taken from any other subject of the
// issuer), then the applying run of (issuer, e-mail) is started, or told to
// go again when one runs; Seen never waits for the one-change slot.
func (w *fnWaker) Seen(ctx context.Context, s wakesock.Seen) error {
	d := w.d
	if d == nil {
		return wakesock.ErrUnavailable
	}
	st, ok := d.st.(seenStore)
	if !ok {
		return wakesock.ErrUnavailable
	}
	if f, ok := dashfile.Email(s.Email); !ok || f != s.Email || !printableASCII(s.Iss) || !printableASCII(s.Sub) {
		return errors.New("a sign-in report of a malformed principal or e-mail")
	}
	is, err := st.GetDashboardIssuer(ctx)
	switch {
	case errors.Is(err, store.ErrNotFound):
		return nil
	case err != nil:
		return err
	case is.Issuer != s.Iss:
		return nil
	}
	changed, _, err := st.RecordPerson(ctx, s.Iss, s.Sub, s.Email)
	if err != nil {
		return err
	}
	w.startRun(st, s, changed)
	return nil
}

// printableASCII: 1 to 255 bytes of printable ASCII, as a principal is.
func printableASCII(s string) bool {
	if len(s) < 1 || len(s) > 255 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// startRun starts the applying run of (iss, email) for sub, or, while one
// runs, has it go again for sub once it ends.
func (w *fnWaker) startRun(st seenStore, s wakesock.Seen, changed bool) {
	k := [2]string{s.Iss, s.Email}
	w.runMu.Lock()
	if w.runs == nil {
		w.runs = map[[2]string]*seenRun{}
	}
	if r := w.runs[k]; r != nil {
		r.sub, r.again = s.Sub, true
		w.runMu.Unlock()
		return
	}
	r := &seenRun{sub: s.Sub}
	w.runs[k] = r
	w.runMu.Unlock()
	life := w.life
	if life == nil {
		life = context.Background()
	}
	if w.bg != nil {
		w.bg.Add(1)
	}
	go func() {
		if w.bg != nil {
			defer w.bg.Done()
		}
		if changed {
			w.labelPush(life)
		}
		for {
			w.runMu.Lock()
			sub := r.sub
			r.again = false
			w.runMu.Unlock()
			w.applyInvites(life, st, k[0], k[1], sub)
			w.runMu.Lock()
			if !r.again || life.Err() != nil {
				delete(w.runs, k)
				w.runMu.Unlock()
				return
			}
			w.runMu.Unlock()
		}
	}()
}

// labelPush writes the file after a label changed, so that the label is in
// it at once; the round's push converger repairs a push that fails here. At
// most one push waits while another runs: the waiting one renders after every
// label recorded before it began, so reports never queue more pushes.
func (w *fnWaker) labelPush(ctx context.Context) {
	select {
	case w.labelQ <- struct{}{}:
	default:
		return // the waiting push renders this label too
	}
	w.labelMu.Lock()
	defer w.labelMu.Unlock()
	<-w.labelQ
	if _, err := w.d.push(ctx); err != nil {
		slog.Warn("dashboard sign-in: the file is not yet written with the person's e-mail", "cause", clean(err))
	}
}

// applyInvites applies the unexpired invitations of (iss, email) to sub,
// oldest first, each under the one-change slot it waits for. It stops when
// the directory gives the address to another subject: an invitation is never
// applied to a subject whose latest sign-in carried another address. A
// failure keeps the invitation and leaves one warning line; it is tried again
// at the person's next sign-in.
func (w *fnWaker) applyInvites(ctx context.Context, st seenStore, iss, email, sub string) {
	ins, err := st.PersonInvites(ctx, iss, email)
	if err != nil {
		if ctx.Err() == nil {
			slog.Warn("dashboard invitations: not read", "issuer", fmt.Sprintf("%q", iss), "email", fmt.Sprintf("%q", email), "cause", clean(err))
		}
		return
	}
	for _, in := range ins {
		select {
		case w.memberSlot <- struct{}{}:
		case <-ctx.Done():
			return
		}
		err := w.applyOne(ctx, st, in, sub)
		<-w.memberSlot
		if errors.Is(err, errHandedOver) || ctx.Err() != nil {
			return
		}
		if err != nil {
			slog.Warn("dashboard invitation not applied; kept for the person's next sign-in", "ref", in.Ref,
				"person", fmt.Sprintf("%q %q", iss, sub), "email", fmt.Sprintf("%q", email), "role", in.Role,
				"cause", pgsock.Sanitize(err.Error(), 512))
		}
	}
}

// errHandedOver: the address now belongs to another subject (checked here,
// and again by the store while the invitation is applied).
var errHandedOver = store.ErrHandedOver

// applyOne applies one invitation within wakesock.MemberBound, the caller
// holding the slot.
func (w *fnWaker) applyOne(ctx context.Context, st seenStore, in store.Invite, sub string) error {
	ctx, cancel := context.WithTimeout(ctx, wakesock.MemberBound)
	defer cancel()
	holder, err := st.PersonByEmail(ctx, in.Issuer, in.Email)
	switch {
	case err == nil && holder != sub:
		return errHandedOver
	case err != nil && !errors.Is(err, store.ErrNotFound): // not found: a full directory did not store it
		return err
	}
	d := w.d
	if d.be == nil || d.be.member == nil {
		return errors.New("the member change is not wired")
	}
	ap, ok := d.be.member(d.adminOps()).(inviteApplier)
	if !ok {
		return errors.New("this daemon's member change cannot apply invitations")
	}
	result, err := ap.ApplyInvite(ctx, in, sub)
	if err == nil && result != "none" { // none: cancelled or lapsed meanwhile
		// No role here: in was read before the wait and may have been replaced
		// since; the member change's own line names the role given.
		slog.Info("dashboard invitation applied", "ref", in.Ref, "person", fmt.Sprintf("%q %q", in.Issuer, sub),
			"email", fmt.Sprintf("%q", in.Email), "result", result)
	}
	return err
}
