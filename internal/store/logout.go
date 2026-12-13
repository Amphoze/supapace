package store

import (
	"context"
	"errors"
	"regexp"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Amphoze/supapace/internal/dashfile"
)

// MaxLogOutsPerPrincipal is the most browser rows (rows of one browser id)
// one principal holds; a further browser folds them into the principal's "" row.
const MaxLogOutsPerPrincipal = 8

// logOutKeep is how long a log-out row is kept, in seconds: the longest
// session and a minute, so that neither the database's clock nor the
// gateway's decides at the exact boundary.
const logOutKeep = MaxSessionSeconds + 60

// ErrNotMember is LogOut's answer for a principal that is a member of no
// project and no dashboard admin. Only LogOut's membership check returns it.
var ErrNotMember = errors.New("store: the principal is a member of no project")

var browserRE = regexp.MustCompile(`^[A-Za-z0-9_-]{22}$`)

// BrowserLogOut refuses the dashboard sessions of the principal made in one
// browser ("" every browser) before NotBefore.
type BrowserLogOut struct {
	Issuer, Subject, Browser string
	NotBefore                time.Time
}

// LogOut records a browser log-out, under an exclusive lock of the table. A
// principal without a member row that is no dashboard admin either is
// ErrNotMember, nothing written: an admin's session changes members whether
// or not the admin is one. Rows older
// than logOutKeep are deleted first. An existing (issuer, subject, browser)
// row keeps the later time; browser "" creates or updates the principal's ""
// row and never folds. A new browser row when the principal already has
// MaxLogOutsPerPrincipal of them, or when the node has dashfile.MaxLogOuts
// rows, folds: the principal's "" row takes the latest time and its browser
// rows go (folded true). A full node is ErrConflict for a new row that would
// add one: a principal without a "" row whose browser rows do not fold.
func (s *Store) LogOut(ctx context.Context, issuer, subject, browser string, notBefore time.Time) (folded bool, err error) {
	if err := checkPrincipal(issuer, subject); err != nil {
		return false, err
	}
	if browser != "" && !browserRE.MatchString(browser) {
		return false, conflictf("a browser id is 22 characters of [A-Za-z0-9_-]")
	}
	if notBefore.After(time.Now().Add(logOutKeep * time.Second)) {
		return false, conflictf("a log-out's time is at most %d seconds ahead", logOutKeep)
	}
	err = s.tx(ctx, func(tx pgx.Tx) error {
		folded = false
		// One writer at a time, so two cannot both take the last place.
		if _, err := tx.Exec(ctx, "lock table browser_logout in exclusive mode"); err != nil {
			return err
		}
		var member bool
		if err := tx.QueryRow(ctx, `select exists (select 1 from member where issuer = $1 and subject = $2)
			or exists (select 1 from dashboard_admin where issuer = $1 and subject = $2)`, issuer, subject).Scan(&member); err != nil {
			return err
		}
		if !member {
			return ErrNotMember
		}
		if _, err := tx.Exec(ctx, "delete from browser_logout where not_before <= now() - $1 * interval '1 second'", logOutKeep); err != nil {
			return err
		}
		var n, mine int
		var has, hasEvery bool
		if err := tx.QueryRow(ctx, `select count(*),
			count(*) filter (where issuer = $1 and subject = $2 and browser <> ''),
			count(*) filter (where issuer = $1 and subject = $2 and browser = $3) > 0,
			count(*) filter (where issuer = $1 and subject = $2 and browser = '') > 0
			from browser_logout`, issuer, subject, browser).Scan(&n, &mine, &has, &hasEvery); err != nil {
			return err
		}
		full := n >= dashfile.MaxLogOuts
		// A fold of MaxLogOutsPerPrincipal browser rows frees places even on a
		// full node; only a new row that adds one is refused there.
		if !has && full && !hasEvery && (browser == "" || mine < MaxLogOutsPerPrincipal) {
			return conflictf("the node has the most live log-outs a dashboard file carries (%d)", dashfile.MaxLogOuts)
		}
		if has || browser == "" || mine < MaxLogOutsPerPrincipal && !full {
			_, err := tx.Exec(ctx, `insert into browser_logout (issuer, subject, browser, not_before) values ($1, $2, $3, $4)
				on conflict (issuer, subject, browser) do update set not_before = greatest(browser_logout.not_before, excluded.not_before)`,
				issuer, subject, browser, notBefore)
			return err
		}
		folded = true
		if _, err := tx.Exec(ctx, `insert into browser_logout (issuer, subject, browser, not_before)
			select $1, $2, '', greatest($3, max(not_before)) from browser_logout where issuer = $1 and subject = $2
			on conflict (issuer, subject, browser) do update set not_before = excluded.not_before`,
			issuer, subject, notBefore); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, "delete from browser_logout where issuer = $1 and subject = $2 and browser <> ''", issuer, subject)
		return err
	})
	return folded, err
}
