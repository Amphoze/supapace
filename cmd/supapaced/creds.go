package main

// The daemon's part of a project's database credentials: the capability the
// admin API asserts before it issues a connection string, resets a password
// or clears the pooler's bans, and the re-key's settle time from the node
// file.

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/Amphoze/supapace/internal/store"
)

type (
	banClearer interface {
		ClearPoolerBans(ctx context.Context, ref string) error
	}
	settleSetter interface {
		SetRekeySettle(time.Duration) error
	}
	// cleanupRequeuer puts a read-only clean-up that made progress back in
	// the queue, no failure counted (the clean-up converger, dash.go).
	cleanupRequeuer interface {
		RequeueReadOnlyCleanup(ctx context.Context, ref string) error
	}
)

// PoolerUnban clears every network ban of ref's pooler tenant. The admin
// client's refusals (pooler.ErrRefused, pooler.ErrTooLarge) come up as they
// are; the caller has judged the project's state.
func (o ops) PoolerUnban(ctx context.Context, ref string) error {
	c, ok := o.d.ag.(banClearer)
	if !ok {
		return fmt.Errorf("%w: this daemon's agent cannot clear the pooler's bans", store.ErrConflict)
	}
	return c.ClearPoolerBans(ctx, ref)
}

// startCreds gives the worker the node file's rekey_settle_s (a development
// node only; the worker refuses it elsewhere and keeps its constant). It
// runs before the worker does.
func (d *daemon) startCreds() {
	s, ok := d.rn.(settleSetter)
	if !ok {
		return
	}
	if err := s.SetRekeySettle(time.Duration(d.cfg.RekeySettleS) * time.Second); err != nil {
		slog.Error("start: rekey_settle_s is not taken; a re-key waits its full settle time", "err", clean(err))
	}
}
