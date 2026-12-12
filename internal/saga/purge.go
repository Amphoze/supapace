package saga

import (
	"context"
	"errors"
	"fmt"

	"github.com/Amphoze/supapace/internal/store"
)

// Purge steps. Key material dies first and the root-owned render tree (the
// plaintext pgsodium key, PostgREST's database password) next, so a
// directory purge that can never finish keeps no secret alive beside the
// data. Only P5 frees the slice, and with it the platform address. The
// project's jobs are cancelled first in P1 and again in P4, before its
// trees go; nothing is deleted off-site (P4 records the obligation). Ps undoes
// what the project's services left, while its keys still exist (svcLeftovers).
//
// A purge takes a deleted project, or one moved to another node whose files
// were removed after the move was confirmed (keep_until is set: the purge
// was queued for that time). Of a moved project it also removes the route
// entry, which answered 503 until now (P1), records no off-site obligation —
// the objects are the new owner's to read (P4) — and ends it purged from
// moved (P5). Any other project is refused before anything is stopped or
// destroyed (P1, P2): a row that went another way since the purge was queued
// keeps its keys.
var purgeSteps = []step{
	{"P1", (*job).stopLeftovers},
	{"Ps", (*job).svcLeftovers},
	{"P2", (*job).destroyKeys},
	{"P3", func(x *job, ctx context.Context) error { return x.r.ag.RemoveRender(ctx, x.op.Ref) }},
	{"P4", (*job).purgeTrees},
	{"P5", (*job).markPurged},
}

// purgeable reports whether the operation's project is a moved one; a project
// a purge does not take is refused, final.
func (x *job) purgeable(ctx context.Context) (moved bool, err error) {
	p, err := x.r.st.GetProject(ctx, x.op.Ref)
	switch {
	case err != nil:
		return false, err
	case p.State == "deleted" || p.State == "purged":
		return false, nil
	case p.State == "moved" && p.KeepUntil != nil:
		return true, nil
	}
	return false, final("conflict", fmt.Errorf("the project is %s: a purge takes a deleted project, or a moved one whose files were removed", p.State))
}

// P1: the project's jobs cancelled, then both containers stopped; no-ops
// when absent, the normal case after D2/D3. A moved project's route entry
// goes here, with the gateway at that route file.
func (x *job) stopLeftovers(ctx context.Context) error {
	moved, err := x.purgeable(ctx)
	if err != nil {
		return err
	}
	if err := x.cancelSubject(ctx); err != nil {
		return err
	}
	if err := x.r.ag.StopPostgREST(ctx, x.op.Ref); err != nil {
		return err
	}
	if err := x.r.ag.StopCluster(ctx, x.op.Ref); err != nil || !moved {
		return err
	}
	gen, err := x.r.ag.SetRoute(ctx, x.op.Ref, nil)
	if err != nil {
		return err
	}
	return x.r.waitGateway(ctx, gen)
}

// P2: the keys destroyed, of a project a purge takes and no other — decided
// and done by the store in one transaction.
func (x *job) destroyKeys(ctx context.Context) error {
	err := x.r.st.DestroyPurgedKeys(ctx, x.op.Ref)
	if errors.Is(err, store.ErrConflict) {
		return final("conflict", err)
	}
	return err
}

// P5: purged — from deleted, or from moved.
func (x *job) markPurged(ctx context.Context) error {
	p, err := x.r.st.GetProject(ctx, x.op.Ref)
	if err != nil {
		return err
	}
	if p.State == "moved" {
		return x.r.st.MarkMovedPurged(ctx, x.op.Ref)
	}
	return x.r.st.MarkPurged(ctx, x.op.Ref)
}

// P4: the project's jobs cancelled again (the repository's purge refuses
// while a job container of the project exists), then the project tree and
// the repository directories removed at the owners' uids — at every layout:
// a switch rolled back to layout 1 leaves its directories behind — and the
// off-site objects recorded as owed a purge; then its dashboard data
// (purgeDashData).
func (x *job) purgeTrees(ctx context.Context) error {
	if err := x.cancelSubject(ctx); err != nil {
		return err
	}
	if err := x.purgeDir(ctx); err != nil {
		return err
	}
	p, err := x.r.st.GetProject(ctx, x.op.Ref)
	if err != nil {
		return err
	}
	repo := x.purgeRepo
	if p.State == "moved" {
		repo = x.purgeRepoLocal
	}
	if err := repo(ctx); err != nil {
		return err
	}
	return x.purgeDashData(ctx)
}

// purgeRepoLocal (a moved project's cleanup and purge): the project's
// repository directories emptied and removed and both quotas cleared, and
// nothing recorded as owed off-site.
func (x *job) purgeRepoLocal(ctx context.Context) error {
	p, err := x.r.st.GetProject(ctx, x.op.Ref)
	if err != nil || p.UID == nil {
		return err
	}
	s, err := bareSpec(x.r.cfg, p, x.op.Epoch, p.Generation, p.Config)
	if err != nil {
		return err
	}
	return x.r.ag.PurgeRepo(ctx, s)
}

// purgeDir (P4 and abort C6): the project tree removed at the project's uid;
// an absent tree is done.
func (x *job) purgeDir(ctx context.Context) error {
	p, err := x.r.st.GetProject(ctx, x.op.Ref)
	if err != nil {
		return err
	}
	if p.UID == nil {
		return nil // never placed: there is no tree
	}
	s, err := bareSpec(x.r.cfg, p, x.op.Epoch, p.Generation, p.Config)
	if err != nil {
		return err
	}
	return x.r.ag.PurgeDir(ctx, s)
}
