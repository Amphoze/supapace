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

// Tokens per member and project: tokenBurst at once, then one every perToken; the functions'
// tester's (purpose "test"), counted apart: testBurst at once, then one every perTest, and
// refused under a code of their own.
const (
	perToken   = 10 * time.Second
	tokenBurst = 6 * perToken
	perTest    = time.Second
	testBurst  = 20 * perTest
)

// token issues a service_role token of the assertion's project to an owner
// or developer, only under an assertion the gateway made for the token route
// (purpose "token") or the functions' tester (purpose "test"), and only while
// a service that needs one is on (Storage, Realtime, Functions or Auth, whose
// admin API takes it; for the tester, Functions). The role
// is read with the signing key, in one snapshot. Each issue is logged once,
// without the token.
func (s *Server) token(ctx context.Context, w http.ResponseWriter, a dashtok.Assertion, f Facts) {
	switch {
	case a.Purpose != "token" && a.Purpose != "test":
		refuse(w, http.StatusForbidden, "not_allowed")
		return
	case RoleClass(a.Role) != "rw":
		refuse(w, http.StatusForbidden, "read_only")
		return
	case !f.Services.Functions && (a.Purpose == "test" || !f.Services.Storage && !f.Services.Realtime && !f.Services.Auth):
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusConflict)
		w.Write([]byte(`{"code":"no_service","message":"No service of this project that needs a token is enabled."}`))
		return
	}
	bucket, per, burst, spent := s.tokens, perToken, tokenBurst, "rate_limited"
	if a.Purpose == "test" {
		bucket, per, burst, spent = s.tests, perTest, testBurst, "tests_limited"
	}
	if !s.take(bucket, a.Ref+"\x00"+a.Iss+"\x00"+a.Sub, per, burst) {
		refuse(w, http.StatusTooManyRequests, spent)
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
