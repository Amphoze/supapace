package dashsock

import (
	"context"
	"errors"
	"io"
	"maps"
	"net/http"
	"slices"

	"github.com/Amphoze/supapace/internal/authcfg"
	"github.com/Amphoze/supapace/internal/dashcfg"
	"github.com/Amphoze/supapace/internal/dashtok"
)

// refuseAuthWords answers the refusal code of AuthConfigRefusals.
func refuseAuthWords(w http.ResponseWriter, code string) {
	r := AuthConfigRefusals[code]
	answer(w, r.Status, AuthConfigRefusal{Code: code, Error: code, Message: r.Message})
}

// authConfig answers the project's Auth settings to any member, masked: the
// answer is masked again here, so no secret value leaves the socket
// whatever the capability returns.
func (s *Server) authConfig(ctx context.Context, w http.ResponseWriter, a dashtok.Assertion) {
	if s.AuthConfig == nil {
		refuseAuthWords(w, "unavailable")
		return
	}
	ans, err := s.AuthConfig.AuthConfig(ctx, a.Ref)
	switch {
	case errors.Is(err, ErrAuthOff):
		refuseAuthWords(w, "not_enabled")
		return
	case err != nil:
		s.unavailable(w, a, "auth_config")
		return
	}
	ans.Masked = authcfg.Mask(ans.Config, ans.SecretsSet)
	answer(w, http.StatusOK, ans)
}

// setAuthConfig changes the project's Auth settings, for an owner or a
// developer under an assertion the gateway made for that (purpose
// "authcfg"). In order: the purpose and the role (403); the capability and
// containment (503); the body (413, 400 bad_request, an empty object
// included); each setting
// (authcfg.Validate, 400 bad_config naming the key); a stored secret
// pointed at a new address without being entered again (authcfg.Retarget,
// against the settings in force: 409 not_enabled, 400 bad_config); the capability's
// refusal (bad_config from its rules between keys, 409 not_enabled, busy or
// not_active, 403 not_a_member, 503 unknown_outcome). One line is logged
// per change, naming the keys and never a value.
func (s *Server) setAuthConfig(ctx context.Context, w http.ResponseWriter, r *http.Request, a dashtok.Assertion) {
	switch {
	case a.Purpose != "authcfg":
		refuse(w, http.StatusForbidden, "not_allowed")
		return
	case a.Role != dashcfg.RoleOwner && a.Role != dashcfg.RoleDeveloper:
		refuse(w, http.StatusForbidden, "owner_or_developer")
		return
	case s.AuthConfig == nil || s.Contained == nil:
		refuseAuthWords(w, "unavailable")
		return
	case !s.Contained():
		refuseAuthWords(w, "containment")
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxAuthConfigBody))
	if mb := (*http.MaxBytesError)(nil); errors.As(err, &mb) {
		refuseAuthWords(w, "body_too_large")
		return
	}
	var changes map[string]string
	if err == nil {
		changes, err = authcfg.DecodeChanges(body)
	}
	clear(body)
	if err != nil || len(changes) == 0 {
		refuseAuthWords(w, "bad_request")
		return
	}
	var ke *authcfg.KeyError
	if err := authcfg.Validate(changes); errors.As(err, &ke) {
		answer(w, http.StatusBadRequest, BadConfigRefusal(ke))
		return
	} else if err != nil {
		refuseAuthWords(w, "bad_request")
		return
	}
	// A change that points a stored secret at a new address must carry the
	// secret again (authcfg.Retarget), against the settings in force.
	if slices.ContainsFunc(slices.Collect(maps.Keys(changes)), func(k string) bool { return authcfg.SecretFor(k) != "" }) {
		cur, err := s.AuthConfig.AuthConfig(ctx, a.Ref)
		switch {
		case errors.Is(err, ErrAuthOff):
			refuseAuthWords(w, "not_enabled")
			return
		case err != nil:
			s.unavailable(w, a, "auth_config")
			return
		}
		set := map[string]bool{}
		for _, k := range cur.SecretsSet {
			set[k] = true
		}
		if err := authcfg.Retarget(cur.Config, changes, set); errors.As(err, &ke) {
			answer(w, http.StatusBadRequest, BadConfigRefusal(ke))
			return
		}
	}
	id, err := s.AuthConfig.SetAuthConfig(ctx, a.Ref, a.Iss, a.Sub, changes)
	switch {
	case errors.As(err, &ke):
		answer(w, http.StatusBadRequest, BadConfigRefusal(ke))
		return
	case errors.Is(err, ErrAuthOff):
		refuseAuthWords(w, "not_enabled")
		return
	case errors.Is(err, ErrNotActive):
		refuseAuthWords(w, "not_active")
		return
	case errors.Is(err, ErrBusy):
		refuseAuthWords(w, "busy")
		return
	case errors.Is(err, ErrUnknownOutcome):
		s.log().Warn("dashboard Auth settings: the store's commit was not answered; they may have been changed",
			"ref", a.Ref, "iss", a.Iss, "sub", a.Sub, "role", a.Role)
		refuseAuthWords(w, "unknown_outcome")
		return
	case errors.Is(err, ErrNotMember):
		refuse(w, http.StatusForbidden, "not_a_member")
		return
	case err != nil:
		s.unavailable(w, a, "auth_config")
		return
	}
	keys := make([]string, 0, len(changes))
	for k := range changes {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	s.log().Info("dashboard Auth settings changed", "ref", a.Ref, "iss", a.Iss, "sub", a.Sub, "role", a.Role,
		"keys", keys, "operation", id)
	answer(w, http.StatusAccepted, AuthConfigPatchAnswer{OperationID: id})
}
