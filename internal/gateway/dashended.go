package gateway

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"time"

	"github.com/Amphoze/supapace/internal/dashfile"
	"github.com/Amphoze/supapace/internal/wakesock"
)

// A log-out ends, on the server, the sessions of one browser of a principal:
// every session cookie carrying that browser id and issued before the
// log-out is refused on every host of this gateway. The record is kept in
// memory, in force at once, and sent to the daemon, which stores it and
// writes it into the dashboard file; the table read from the file then holds
// it across a restart of the gateway. Until the daemon has it, the entry is
// pending and sent again every logOutResend. The memory is a bounded cache of
// the daemon's records: entries die with the longest session, at most
// maxEnded are kept, at most maxEndedPerPrincipal browsers of one principal
// before they fold into the principal's every-browser entry.

// browserKey is a principal's browser; bid "" is every browser of p.
type browserKey struct {
	p   principal
	bid string
}

// endedRec is a log-out kept in memory: sessions issued before notBefore
// (unix seconds) are refused; pending until the daemon has acknowledged it.
type endedRec struct {
	notBefore int64
	pending   bool
}

// maxSessionSeconds is the longest session a dashboard file allows.
const maxSessionSeconds = 8 * 3600

const (
	maxEnded             = 4096                    // entries kept in memory, node-wide
	maxEndedPerPrincipal = 8                       // browser entries of one principal before they fold into its "" entry
	endedKeep            = dashfile.MaxLogOutAhead // seconds an entry lives past its notBefore: longer than any session
	logOutWait           = 2 * time.Second         // a log-out's send to the daemon, the wait for its slot included
	logOutResend         = 5 * time.Second         // how often pending entries are sent again
	maxLogOutSends       = 1                       // sends in flight, node-wide: the wake socket's other routes keep theirs
)

// logOutSink records a log-out with the daemon (wakesock.Client).
type logOutSink interface {
	LogOut(ctx context.Context, l wakesock.LogOut) error
}

// errNoSink: nobody records log-outs; every entry stays pending.
var errNoSink = errors.New("gateway: no log-out sink")

// SetLogOutSink gives d what records log-outs with the daemon; call before
// Watch, whose goroutine sends pending records again. nil: every record
// stays pending.
func (d *Dashboard) SetLogOutSink(x logOutSink) {
	if d != nil {
		d.logOut = x
	}
}

// The results of a log-out, as its signed-out page tells them.
const (
	logOutRecorded = "recorded" // the daemon has it
	logOutPending  = "pending"  // kept in memory and sent again until the daemon has it
	logOutRefused  = "refused"  // not recorded, and not tried again
)

// endLogOut ends the sessions of p's browser bid issued up to now. A
// principal with no project in dt that is no admin of dt either gets nothing
// recorded and nothing counted: refused. Otherwise the entry is kept in
// memory (folded into p's "" entry past maxEndedPerPrincipal browsers; not
// kept when the memory is full of entries it cannot drop) and sent to the
// daemon within logOutWait:
// recorded when the daemon acknowledged it, pending when it is kept to be
// sent again, refused when the daemon answered full or not a member, or the
// entry was not kept.
func (d *Dashboard) endLogOut(ctx context.Context, dt *dashTable, p principal, bid string, now int64) string {
	if _, admin := dt.admins[p]; !admin && !memberOfAny(dt, p) {
		return logOutRefused
	}
	nb := now + 1
	k := browserKey{p, bid}
	d.mu.Lock()
	d.pruneEnded(now)
	k, nb, folded, kept := d.keepEnded(dt, k, nb)
	d.mu.Unlock()
	if folded {
		d.countSignIn("_", causeLogOutFolded)
	}
	if !kept {
		d.countSignIn("_", causeLogOutFull)
	}
	err := d.sendLogOut(ctx, k, nb)
	switch {
	case err == nil:
		d.countSignIn("_", causeLogOut)
		return logOutRecorded
	case errors.Is(err, wakesock.ErrFull):
		if kept {
			d.countSignIn("_", causeLogOutFull)
		}
	case errors.Is(err, wakesock.ErrNotMember):
		if kept {
			d.countSignIn("_", causeLogOutPending) // a removal raced the log-out
		}
	case kept:
		d.countSignIn("_", causeLogOutPending)
		return logOutPending
	}
	return logOutRefused
}

// memberOfAny reports whether p holds a role in a project of dt.
func memberOfAny(dt *dashTable, p principal) bool {
	for _, members := range dt.roles {
		if _, ok := members[p]; ok {
			return true
		}
	}
	return false
}

// pruneEnded drops the entries past their life. Under d.mu.
func (d *Dashboard) pruneEnded(now int64) {
	for k, e := range d.ended {
		if e.notBefore+endedKeep <= now {
			delete(d.ended, k)
		}
	}
}

// keepEnded records k as pending from nb, and returns the key and notBefore
// to send: p's "" entry when k folds into it. kept is false when the memory
// is full and no entry can go. Under d.mu.
func (d *Dashboard) keepEnded(dt *dashTable, k browserKey, nb int64) (browserKey, int64, bool, bool) {
	if d.ended == nil {
		d.ended = map[browserKey]*endedRec{}
	}
	folded := false
	if _, ok := d.ended[k]; !ok && k.bid != "" {
		n := 0
		for o := range d.ended {
			if o.p == k.p && o.bid != "" {
				n++
			}
		}
		if n >= maxEndedPerPrincipal {
			// The principal's other browsers are ended too: self-harm only.
			for o, e := range d.ended {
				if o.p == k.p && o.bid != "" {
					nb = max(nb, e.notBefore)
					delete(d.ended, o)
				}
			}
			k, folded = browserKey{k.p, ""}, true
		}
	}
	if e, ok := d.ended[k]; ok {
		e.notBefore, e.pending = max(e.notBefore, nb), true
		return k, e.notBefore, folded, true
	}
	if len(d.ended) >= maxEnded {
		// Acknowledged entries the table already holds, as the browser's row
		// or as the principal's every-browser row it was folded into, are
		// not needed.
		for o, e := range d.ended {
			if !e.pending && max(dt.loggedOut[o], dt.loggedOut[browserKey{o.p, ""}]) >= e.notBefore {
				delete(d.ended, o)
			}
		}
		if len(d.ended) >= maxEnded {
			return k, nb, folded, false
		}
	}
	d.ended[k] = &endedRec{notBefore: nb, pending: true}
	return k, nb, folded, true
}

// sendLogOut sends k's log-out from nb to the sink within logOutWait, the
// wait for the one slot included, and marks k's entry by the answer: kept
// and no longer sent on success or ErrFull, dropped on ErrNotMember. An
// entry raised meanwhile stays pending.
func (d *Dashboard) sendLogOut(ctx context.Context, k browserKey, nb int64) error {
	if d.logOut == nil {
		return errNoSink
	}
	ctx, cancel := context.WithTimeout(ctx, logOutWait)
	defer cancel()
	select {
	case d.logOutSends <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	err := d.logOut.LogOut(ctx, wakesock.LogOut{Iss: k.p.iss, Sub: k.p.sub, Browser: k.bid, NotBefore: nb})
	<-d.logOutSends
	d.mu.Lock()
	defer d.mu.Unlock()
	if e, ok := d.ended[k]; ok && e.notBefore == nb {
		switch {
		case err == nil, errors.Is(err, wakesock.ErrFull):
			e.pending = false
		case errors.Is(err, wakesock.ErrNotMember):
			delete(d.ended, k)
		}
	}
	return err
}

// endedNotBefore is the time before which a cookie session of p's browser
// bid is refused: the latest of p's revocation and the log-outs of that
// browser and of every browser of p, in dt and in memory. Not for MCP
// tokens, whose sessions carry no browser.
func (d *Dashboard) endedNotBefore(dt *dashTable, p principal, bid string) int64 {
	nb := max(dt.notBefore[p], dt.loggedOut[browserKey{p, bid}], dt.loggedOut[browserKey{p, ""}])
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, k := range [2]browserKey{{p, bid}, {p, ""}} {
		if e, ok := d.ended[k]; ok {
			nb = max(nb, e.notBefore)
		}
	}
	return nb
}

// resendLogOuts sends the pending entries again every logOutResend, one
// after another through the same slot, stopping at the first failure, until
// ctx ends. Started by Watch.
func (d *Dashboard) resendLogOuts(ctx context.Context) {
	tick := time.NewTicker(logOutResend)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		d.resendPending(ctx)
	}
}

// resendPending is one pass of resendLogOuts.
func (d *Dashboard) resendPending(ctx context.Context) {
	if d.logOut == nil {
		return
	}
	type send struct {
		k  browserKey
		nb int64
	}
	d.mu.Lock()
	d.pruneEnded(time.Now().Unix())
	var todo []send
	for k, e := range d.ended {
		if e.pending {
			todo = append(todo, send{k, e.notBefore})
		}
	}
	d.mu.Unlock()
	slices.SortFunc(todo, func(a, b send) int { return cmp.Compare(a.nb, b.nb) })
	for _, s := range todo {
		if err := d.sendLogOut(ctx, s.k, s.nb); err != nil && !errors.Is(err, wakesock.ErrNotMember) && !errors.Is(err, wakesock.ErrFull) {
			return
		}
	}
}
