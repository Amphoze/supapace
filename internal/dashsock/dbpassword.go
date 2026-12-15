package dashsock

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"strings"
	"time"

	"github.com/Amphoze/supapace/internal/dashcfg"
	"github.com/Amphoze/supapace/internal/dashtok"
)

// MaxPasswordBody is the largest body POST /v1/db-password takes, in bytes.
const MaxPasswordBody = 1 << 10

// The password rule: MinPassword to MaxPassword bytes, each printable ASCII
// other than the space (0x21 to 0x7e), at least MinDistinct of them
// different. PasswordRule is the one sentence of every refusal under it.
// The minimum is for a generated password: the project's read-only login can
// read the postgres login's verifier (pg_authid, through pg_read_all_data),
// so a short or chosen one could be guessed offline.
const (
	MinPassword  = 32
	MaxPassword  = 128
	MinDistinct  = 8
	PasswordRule = "The password must be 32 to 128 characters long, each a printable ASCII character other than a space, with at least 8 different characters."
)

const textBadBody = `The request must be a JSON object with one member, "password", a string, of at most 1 KiB.`

// DBPasswordRefusals are the refusals of POST /v1/db-password that carry
// words, by code: the status and the message. None holds anything of the
// request.
var DBPasswordRefusals = map[string]struct {
	Status  int
	Message string
}{
	"unavailable":     {http.StatusServiceUnavailable, "The database password cannot be set from the dashboard on this node."},
	"containment":     {http.StatusServiceUnavailable, "The node cannot verify its isolation right now, so the database password is not changed. Tell the platform's operator."},
	"no_pooler":       {http.StatusConflict, "This node has no pooler, so the database password is not set from the dashboard; the platform's operator sets it."},
	"body_too_large":  {http.StatusRequestEntityTooLarge, textBadBody},
	"bad_request":     {http.StatusBadRequest, textBadBody},
	"bad_password":    {http.StatusBadRequest, PasswordRule},
	"password_in_use": {http.StatusBadRequest, "That password cannot be used for this project. Choose another."},
	"unknown_outcome": {http.StatusServiceUnavailable, "The node could not confirm that the new password was saved: it may have been set, and its change may be running. Try the new password in a few minutes before you reset it again."},
	// busy with no cause named: an operation of another kind is open. The
	// other causes have their own words (busyMessage).
	"busy": {http.StatusConflict, "Another operation of this project is running. Nothing was changed; try again when it has ended."},
}

// The words of busy for its other causes.
const (
	textSettling  = "A password change of this project is still settling: a new password is accepted about %s after the previous one began. Nothing was changed; try again then."
	textQueued    = "A password change that a member change asked for is waiting to run: a new password is accepted about %s after it has run. Nothing was changed; try again then."
	textNotActive = "The project is not active: an earlier operation of it did not finish, so its password cannot be set. Nothing was changed; tell the platform's operator."
)

// PasswordBusy is ErrBusy for a password change of the project: one open,
// running or settling, or (Queued) one queued to run. Settle is how long
// after a password change began a new one is accepted.
type PasswordBusy struct {
	Queued bool
	Settle time.Duration
}

func (PasswordBusy) Error() string {
	return "dashsock: a password change of the project is in progress"
}

// Is makes a PasswordBusy an ErrBusy.
func (PasswordBusy) Is(target error) bool { return target == ErrBusy }

// ErrNotActive is ErrBusy for a project that is not active.
var ErrNotActive = fmt.Errorf("%w: the project is not active", ErrBusy)

// ErrUnknownOutcome is what DBPassword.SetDBPassword returns when the store
// was asked to commit and no answer came: the password may have been set.
var ErrUnknownOutcome = errors.New("dashsock: the outcome is unknown")

// busyMessage is the message of busy for err, an ErrBusy.
func busyMessage(err error) string {
	var pb PasswordBusy
	switch {
	case errors.As(err, &pb):
		n := max(1, int(math.Ceil(pb.Settle.Minutes())))
		d := fmt.Sprintf("%d minutes", n)
		if n == 1 {
			d = "1 minute"
		}
		if pb.Queued {
			return fmt.Sprintf(textQueued, d)
		}
		return fmt.Sprintf(textSettling, d)
	case errors.Is(err, ErrNotActive):
		return textNotActive
	}
	return DBPasswordRefusals["busy"].Message
}

// PasswordOK reports whether p keeps the password rule.
func PasswordOK(p string) bool {
	if len(p) < MinPassword || len(p) > MaxPassword {
		return false
	}
	var seen [128]bool
	distinct := 0
	for i := 0; i < len(p); i++ {
		c := p[i]
		if c < 0x21 || c > 0x7e {
			return false
		}
		if !seen[c] {
			seen[c] = true
			distinct++
		}
	}
	return distinct >= MinDistinct
}

// ReadPassword reads a body of exactly one JSON object whose one member is
// "password", spelled exactly, a string, and nothing after it.
func ReadPassword(body []byte) (string, bool) {
	dec := json.NewDecoder(strings.NewReader(string(body)))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return "", false
	}
	var pw string
	seen := false
	for dec.More() {
		k, err := dec.Token()
		if err != nil || k != "password" || seen {
			return "", false
		}
		v, err := dec.Token()
		s, ok := v.(string)
		if err != nil || !ok {
			return "", false
		}
		pw, seen = s, true
	}
	if tok, err := dec.Token(); err != nil || tok != json.Delim('}') || !seen {
		return "", false
	}
	if _, err := dec.Token(); err != io.EOF {
		return "", false
	}
	return pw, true
}

// PasswordRefusal is the body of one of DBPasswordRefusals: its code, as
// "code" (the socket's member) and as "error", and its message.
type PasswordRefusal struct {
	Code    string `json:"code"`
	Error   string `json:"error"`
	Message string `json:"message"`
}

// refuseWords answers the refusal code of DBPasswordRefusals.
func refuseWords(w http.ResponseWriter, code string) {
	r := DBPasswordRefusals[code]
	answer(w, r.Status, PasswordRefusal{code, code, r.Message})
}

// refuseBusy answers busy with the words of err's cause.
func refuseBusy(w http.ResponseWriter, err error) {
	answer(w, http.StatusConflict, PasswordRefusal{"busy", "busy", busyMessage(err)})
}

// DBPasswordAnswer is the answer to POST /v1/db-password: the re-key's operation.
type DBPasswordAnswer struct {
	OperationID int64 `json:"operation_id"`
}

// dbPassword sets the project's database password, for an owner only and
// under an assertion the gateway made for the dashboard's reset (purpose
// "dbpass"). In order: the purpose and the role (403); the capability (503
// unavailable); containment (503 containment); a pooler label (409
// no_pooler); the body (413 body_too_large, 400 bad_request); the rule
// (400 bad_password); another login's password (400 password_in_use); the
// store's refusal (409 busy, in the words of its cause); a commit without an
// answer (503 unknown_outcome: the password may have been set). A commit
// the store made is answered 202, though the request's time ran out while it
// committed. One line is logged per password set, and per unknown outcome,
// without the password; never the password in an answer, an error or a log
// line.
func (s *Server) dbPassword(ctx context.Context, w http.ResponseWriter, r *http.Request, a dashtok.Assertion) {
	switch {
	case a.Purpose != "dbpass":
		refuse(w, http.StatusForbidden, "not_allowed")
		return
	case a.Role != dashcfg.RoleOwner:
		refuse(w, http.StatusForbidden, "not_owner")
		return
	case s.DBPassword == nil || s.Contained == nil:
		refuseWords(w, "unavailable")
		return
	case !s.Contained():
		refuseWords(w, "containment")
		return
	case s.PoolerLabel == "":
		refuseWords(w, "no_pooler")
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxPasswordBody))
	if mb := (*http.MaxBytesError)(nil); errors.As(err, &mb) {
		refuseWords(w, "body_too_large")
		return
	}
	pw, ok := ReadPassword(body)
	clear(body)
	if err != nil || !ok {
		refuseWords(w, "bad_request")
		return
	}
	if !PasswordOK(pw) {
		refuseWords(w, "bad_password")
		return
	}
	id, err := s.DBPassword.SetDBPassword(ctx, a.Ref, a.Iss, a.Sub, pw)
	switch {
	case errors.Is(err, ErrBusy):
		refuseBusy(w, err)
		return
	case errors.Is(err, ErrUnknownOutcome):
		s.log().Warn("dashboard database password: the store's commit was not answered; it may have been set",
			"ref", a.Ref, "iss", a.Iss, "sub", a.Sub, "role", a.Role)
		refuseWords(w, "unknown_outcome")
		return
	case errors.Is(err, ErrPasswordInUse):
		refuseWords(w, "password_in_use")
		return
	case errors.Is(err, ErrNotMember):
		refuse(w, http.StatusForbidden, "not_a_member")
		return
	case err != nil:
		s.unavailable(w, a, "db_password")
		return
	}
	s.log().Info("dashboard database password set", "ref", a.Ref, "iss", a.Iss, "sub", a.Sub, "role", a.Role, "operation", id)
	answer(w, http.StatusAccepted, DBPasswordAnswer{OperationID: id})
}
