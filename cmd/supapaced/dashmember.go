package main

// A dashboard admin's member change, the daemon's half: the gateway asks over
// the wake socket on the admin's behalf, and the admin API's own change
// (adminapi.MemberChanger) decides from the store at every call.

import (
	"context"

	"github.com/Amphoze/supapace/internal/wakesock"
)

// ChangeMember is the wake socket's member request (wakesock.MemberHandler):
// one at a time, a second answered busy before anything is read;
// unavailable before the backend is wired. The slot is held until the change
// returns, past the socket's answer when it outlives its bound.
func (w *fnWaker) ChangeMember(ctx context.Context, m wakesock.MemberChange) (wakesock.MemberResult, error) {
	d := w.d
	if d == nil || d.be == nil || d.be.member == nil {
		return wakesock.MemberResult{}, wakesock.ErrUnavailable
	}
	select {
	case w.memberSlot <- struct{}{}:
	default:
		return wakesock.MemberResult{}, wakesock.ErrBusy
	}
	defer func() { <-w.memberSlot }()
	return d.be.member(d.adminOps()).ChangeMember(ctx, m)
}
