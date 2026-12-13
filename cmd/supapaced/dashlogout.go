package main

// The dashboard's log-out record, the daemon's half: the gateway asks over
// the wake socket, the store records the browser log-out of a member, and
// the dashboard file carries it before the answer. The browser id is never
// logged.

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/Amphoze/supapace/internal/pgsock"
	"github.com/Amphoze/supapace/internal/store"
	"github.com/Amphoze/supapace/internal/wakesock"
)

// logOutStore records a browser log-out (*store.Store).
type logOutStore interface {
	LogOut(ctx context.Context, issuer, subject, browser string, notBefore time.Time) (bool, error)
}

// LogOut is the wake socket's log-out request (wakesock.LogOutHandler): nil
// once the row is committed and the dashboard file written; ErrFull when the
// store has no room; ErrNotMember when the principal holds no member row and
// is no dashboard admin, nothing written and nothing pushed; any other error
// is unavailable.
func (w *fnWaker) LogOut(ctx context.Context, l wakesock.LogOut) error {
	d := w.d
	if d == nil {
		return wakesock.ErrUnavailable
	}
	st, ok := d.st.(logOutStore)
	if !ok {
		return wakesock.ErrUnavailable
	}
	folded, err := st.LogOut(ctx, l.Iss, l.Sub, l.Browser, time.Unix(l.NotBefore, 0))
	switch {
	case errors.Is(err, store.ErrNotMember):
		return wakesock.ErrNotMember
	case errors.Is(err, store.ErrConflict):
		return wakesock.ErrFull
	case err != nil:
		return err
	}
	if _, err := d.push(ctx); err != nil {
		return err
	}
	if folded {
		slog.Info("dashboard log-out: a principal's browsers folded into one record for every browser",
			"issuer", pgsock.Sanitize(l.Iss, 255), "subject", pgsock.Sanitize(l.Sub, 255))
	}
	return nil
}
