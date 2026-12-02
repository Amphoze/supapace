package dashsock

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/Amphoze/supapace/internal/dashtok"
)

// TokenTTL is the lifetime of every token POST /v1/token issues, whatever
// the page asked for.
const TokenTTL = 300 * time.Second

// Tokens per member and project: tokenBurst at once, then one every perToken.
const (
	perToken   = 10 * time.Second
	tokenBurst = 6 * perToken
)

// token issues a service_role token of the assertion's project to an owner
// or developer, only under an assertion the gateway made for the token route
// (purpose "token") and only while a service that needs one is on. The role
// is read with the signing key, in one snapshot. Each issue is logged once,
// without the token.
func (s *Server) token(ctx context.Context, w http.ResponseWriter, a dashtok.Assertion, f Facts) {
	switch {
	case a.Purpose != "token":
		refuse(w, http.StatusForbidden, "not_allowed")
		return
	case RoleClass(a.Role) != "rw":
		refuse(w, http.StatusForbidden, "read_only")
		return
	case !f.Services.Storage && !f.Services.Realtime && !f.Services.Functions:
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusConflict)
		w.Write([]byte(`{"code":"no_service","message":"No service of this project that needs a token is enabled."}`))
		return
	}
	if !s.take(s.tokens, a.Ref+"\x00"+a.Iss+"\x00"+a.Sub, perToken, tokenBurst) {
		refuse(w, http.StatusTooManyRequests, "rate_limited")
		return
	}
	iat := s.now()
	exp := iat.Add(TokenTTL)
	tok, err := s.projects.ServiceToken(ctx, a.Ref, a.Iss, a.Sub, a.Role, iat, exp)
	if errors.Is(err, ErrNotMember) {
		refuse(w, http.StatusForbidden, "not_a_member")
		return
	}
	if err != nil {
		s.unavailable(w, a, "token")
		return
	}
	s.log().Info("dashboard token issued", "ref", a.Ref, "iss", a.Iss, "sub", a.Sub, "role", a.Role, "exp", exp.Unix())
	answer(w, http.StatusOK, TokenAnswer{Token: tok, ExpiresAt: exp.UTC().Format(time.RFC3339)})
}
