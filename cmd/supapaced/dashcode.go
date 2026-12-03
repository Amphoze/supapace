package main

// The dashboard's code exchange: the one outbound call of a sign-in with the
// authorization-code flow. The gateway has no route out of the node (nothing
// is routed out of its bridges), so it asks over the wake socket and this
// daemon, in the host's namespace, redeems the code. The request names the
// code and its PKCE verifier and nothing else: the token endpoint, the
// client, its secret, the trusted authority and the redirect address are the
// stored registration and the node's own studio domain.

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/Amphoze/supapace/internal/adminapi"
	"github.com/Amphoze/supapace/internal/dashcfg"
	"github.com/Amphoze/supapace/internal/secrets"
	"github.com/Amphoze/supapace/internal/store"
	"github.com/Amphoze/supapace/internal/tokenep"
	"github.com/Amphoze/supapace/internal/wakesock"
)

// codeSlots is the exchanges in flight: the wake socket has 16 connections
// and each exchange holds one for up to the call's bound, so the wakes keep
// twelve whatever the sign-in endpoint is sent. The gateway sends no more at
// a time (it queues the rest), so the refusal below is a second line.
const codeSlots = 4

// codeLogEvery: a reason is logged at most this often. A failed exchange can
// be caused at will from outside; the gateway counts each by its cause.
const codeLogEvery = time.Minute

// issuerSource reads the stored dashboard issuer (*store.Store).
type issuerSource interface {
	GetDashboardIssuer(ctx context.Context) (store.DashboardIssuer, error)
}

// codeExchange is the wake socket's wakesock.CodeHandler.
type codeExchange struct {
	st     issuerSource
	kek    secrets.KEK
	domain string // the studio domain
	slots  chan struct{}
	call   func(context.Context, tokenep.Request) (string, error) // tokenep.Exchange; a seam

	mu     sync.Mutex
	logged map[string]time.Time
}

func newCodeExchange(st issuerSource, kek secrets.KEK, studioDomain string) *codeExchange {
	return &codeExchange{st: st, kek: kek, domain: studioDomain, slots: make(chan struct{}, codeSlots),
		call: tokenep.Exchange, logged: map[string]time.Time{}}
}

// Exchange redeems code at the registered token endpoint: the ID token,
// wakesock.ErrRefused when the endpoint gave none, wakesock.ErrUnavailable
// otherwise. The reason is logged here, rarely; the error carries none.
func (c *codeExchange) Exchange(ctx context.Context, code, verifier string) (string, error) {
	select {
	case c.slots <- struct{}{}:
		defer func() { <-c.slots }()
	default:
		return "", wakesock.ErrUnavailable
	}
	is, err := c.st.GetDashboardIssuer(ctx)
	switch {
	case err != nil && !errors.Is(err, store.ErrNotFound):
		c.note("the stored dashboard issuer could not be read")
		return "", wakesock.ErrUnavailable
	case err != nil || is.Flow != store.FlowCode:
		c.note("no dashboard issuer of the code flow is registered")
		return "", wakesock.ErrUnavailable
	}
	req := tokenep.Request{URL: is.TokenURL, ClientID: is.ClientID, CAPEM: is.TokenCA, Code: code, Verifier: verifier,
		RedirectURI: dashcfg.CallbackURL(c.domain)}
	if is.ClientSecret != nil {
		plain, err := secrets.OpenNode(c.kek, adminapi.ClientSecretName, is.ClientSecret)
		if err != nil {
			c.note("the stored client secret does not open with this node's key; run 'supapace dashboard issuer set' again")
			return "", wakesock.ErrUnavailable
		}
		req.ClientSecret = string(plain)
		clear(plain)
	}
	tok, err := c.call(ctx, req)
	switch {
	case errors.Is(err, tokenep.ErrRefused):
		c.note(err.Error())
		return "", wakesock.ErrRefused
	case err != nil:
		c.note(err.Error())
		return "", wakesock.ErrUnavailable
	}
	return tok, nil
}

// note logs why an exchange gave no token, each reason at most once a
// minute. A reason is one of this file's or of tokenep's fixed texts.
func (c *codeExchange) note(reason string) {
	now := time.Now()
	c.mu.Lock()
	last, seen := c.logged[reason]
	if !seen || now.Sub(last) >= codeLogEvery {
		c.logged[reason] = now
	}
	c.mu.Unlock()
	if !seen || now.Sub(last) >= codeLogEvery {
		slog.Warn("dashboard sign-in: a code was not redeemed", "reason", reason)
	}
}

// Exchange is the wake socket's code request (wakesock.CodeHandler): on a
// node without a studio domain, or before the backend is wired, there is
// nothing to ask.
func (w *fnWaker) Exchange(ctx context.Context, code, verifier string) (string, error) {
	d := w.d
	if d == nil || d.be == nil || d.be.code == nil {
		return "", wakesock.ErrUnavailable
	}
	return d.be.code.Exchange(ctx, code, verifier)
}
