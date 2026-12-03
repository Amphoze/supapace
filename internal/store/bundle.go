package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Amphoze/supapace/internal/bklimit"
	"github.com/Amphoze/supapace/internal/dashfile"
	"github.com/Amphoze/supapace/internal/fleet"
	"github.com/Amphoze/supapace/internal/jobio"
	"github.com/Amphoze/supapace/internal/jwtx"
	"github.com/Amphoze/supapace/internal/nodecfg"
	"github.com/Amphoze/supapace/internal/secrets"
	"github.com/Amphoze/supapace/internal/walname"
)

// Records moves a project's record between two nodes' stores: the rows a
// move carries (ExportBody, ImportBody) and the signed list of its off-site
// objects (WriteRecord, LoadRecord).
type Records struct {
	s *Store
	k secrets.KEK
}

// NewRecords returns the records of s, whose DEKs are wrapped under k.
func NewRecords(s *Store, k secrets.KEK) *Records { return &Records{s: s, k: k} }

// dekKEKID is the kek_id of a DEK wrapped under this node's KEK.
const dekKEKID = "node"

// bodyFormat is the version of the body's JSON.
const bodyFormat = 1

// body is what a move carries of a project: the rows that travel, the DEK
// in clear. Every other row of the project is rebuilt on the target or stays
// behind.
type body struct {
	Format        int             `json:"format"`
	Schema        int             `json:"schema"`
	Ref           string          `json:"ref"`
	Set           string          `json:"set"`
	Project       carriedProject  `json:"project"`
	DEK           []byte          `json:"dek"`
	Secrets       []carriedSecret `json:"secrets"`
	Keys          []carriedKey    `json:"keys"`
	Timelines     []carriedTLI    `json:"timelines"`
	Gaps          []carriedGap    `json:"gaps"`
	RestorePoints []carriedPoint  `json:"restore_points"`
	BackupSet     carriedSet      `json:"backup_set"`
	Members       []carriedMember `json:"members"`
	MCPEnabledAt  *time.Time      `json:"mcp_enabled_at"`
	MCPTokens     []carriedToken  `json:"mcp_tokens"`
	Revocations   []carriedRevoke `json:"revocations"`
}

type carriedProject struct {
	Ref        string          `json:"ref"`
	Name       string          `json:"name"`
	Config     ProjectConfig   `json:"config"`
	UserRoles  []string        `json:"user_roles"`
	CreatedAt  time.Time       `json:"created_at"`
	Settings   json.RawMessage `json:"settings"`
	Conns      int             `json:"conns"`
	SvcAdmit   json.RawMessage `json:"svc_admit"`
	OwnerEpoch int64           `json:"owner_epoch"`
}

type carriedSecret struct {
	Name       string    `json:"name"`
	Nonce      []byte    `json:"nonce"`
	Ciphertext []byte    `json:"ciphertext"`
	CreatedAt  time.Time `json:"created_at"`
}

type carriedKey struct {
	KID       string          `json:"kid"`
	Class     string          `json:"class"`
	JWK       json.RawMessage `json:"jwk"`
	CreatedAt time.Time       `json:"created_at"`
}

type carriedTLI struct {
	TLI       int       `json:"tli"`
	State     string    `json:"state"`
	CreatedAt time.Time `json:"created_at"`
}

type carriedGap struct {
	Cause  string    `json:"cause"`
	First  string    `json:"first_segment"`
	Last   string    `json:"last_segment"`
	Detail string    `json:"detail"`
	At     time.Time `json:"at"`
}

type carriedPoint struct {
	Name      string    `json:"name"`
	LSN       string    `json:"lsn"`
	TLI       int       `json:"tli"`
	CreatedAt time.Time `json:"created_at"`
}

type carriedSet struct {
	Label        string    `json:"label"`
	TLI          int       `json:"tli"`
	StartSegment string    `json:"start_segment"`
	StopSegment  string    `json:"stop_segment"`
	StartLSN     string    `json:"start_lsn"`
	StopLSN      string    `json:"stop_lsn"`
	StartAt      time.Time `json:"start_at"`
	StopAt       time.Time `json:"stop_at"`
}

type carriedMember struct {
	Issuer  string    `json:"issuer"`
	Subject string    `json:"subject"`
	Role    string    `json:"role"`
	AddedAt time.Time `json:"added_at"`
}

type carriedToken struct {
	ID        string    `json:"id"`
	Issuer    string    `json:"issuer"`
	Subject   string    `json:"subject"`
	Role      string    `json:"role"`
	Hash      []byte    `json:"hash"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`
	ReadOnly  bool      `json:"read_only"`
}

type carriedRevoke struct {
	Issuer    string    `json:"issuer"`
	Subject   string    `json:"subject"`
	NotBefore time.Time `json:"not_before"`
}

// ExportBody returns the rows a move carries of ref, read in one
// transaction, with its DEK in clear: the caller seals the body at once and
// clears it. The backup set carried is the newest one completely off-site
// (listed, not removed); none is ErrNotFound.
func (r *Records) ExportBody(ctx context.Context, ref string) ([]byte, error) {
	if !refRE.MatchString(ref) {
		return nil, ErrBadRef
	}
	b := body{Format: bodyFormat, Schema: schemaVersion, Ref: ref}
	var nonce, wrapped []byte
	err := pgx.BeginTxFunc(ctx, r.s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		p := &b.Project
		if err := tx.QueryRow(ctx, `select ref, name, config, user_roles, created_at, settings, conns, svc_admit, owner_epoch
			from project where ref = $1`, ref).Scan(&p.Ref, &p.Name, &p.Config, &p.UserRoles, &p.CreatedAt, &p.Settings,
			&p.Conns, &p.SvcAdmit, &p.OwnerEpoch); err != nil {
			return err
		}
		var destroyed bool
		if err := tx.QueryRow(ctx, "select nonce, wrapped, destroyed_at is not null from project_dek where ref = $1", ref).
			Scan(&nonce, &wrapped, &destroyed); err != nil {
			return err
		}
		if destroyed {
			return ErrDestroyed
		}
		s := &b.BackupSet
		if err := tx.QueryRow(ctx, `select label, tli, start_segment, stop_segment, start_lsn::text, stop_lsn::text, start_at, stop_at
			from backup_set where subject = $1 and listed_at is not null and offsite_removed_at is null
			order by stop_at desc, label desc limit 1`, ref).Scan(&s.Label, &s.TLI, &s.StartSegment, &s.StopSegment,
			&s.StartLSN, &s.StopLSN, &s.StartAt, &s.StopAt); err != nil {
			return err
		}
		b.Set = s.Label
		var err error
		q := func(sql string, scan func(pgx.Rows) error) {
			if err != nil {
				return
			}
			var rows pgx.Rows
			if rows, err = tx.Query(ctx, sql, ref); err != nil {
				return
			}
			defer rows.Close()
			for err == nil && rows.Next() {
				err = scan(rows)
			}
			if err == nil {
				err = rows.Err()
			}
		}
		q("select name, nonce, ciphertext, created_at from secret where ref = $1 order by name", func(rs pgx.Rows) error {
			var x carriedSecret
			err := rs.Scan(&x.Name, &x.Nonce, &x.Ciphertext, &x.CreatedAt)
			b.Secrets = append(b.Secrets, x)
			return err
		})
		q("select kid, class, jwk, created_at from project_key where ref = $1 order by kid", func(rs pgx.Rows) error {
			var x carriedKey
			var jwk []byte
			err := rs.Scan(&x.KID, &x.Class, &jwk, &x.CreatedAt)
			x.JWK = jwk
			b.Keys = append(b.Keys, x)
			return err
		})
		q("select tli, state, created_at from backup_timeline where subject = $1 order by tli", func(rs pgx.Rows) error {
			var x carriedTLI
			err := rs.Scan(&x.TLI, &x.State, &x.CreatedAt)
			b.Timelines = append(b.Timelines, x)
			return err
		})
		q("select cause, first_segment, last_segment, detail, at from backup_gap where subject = $1 order by id", func(rs pgx.Rows) error {
			var x carriedGap
			err := rs.Scan(&x.Cause, &x.First, &x.Last, &x.Detail, &x.At)
			b.Gaps = append(b.Gaps, x)
			return err
		})
		q("select name, lsn::text, tli, created_at from restore_point where ref = $1 order by name", func(rs pgx.Rows) error {
			var x carriedPoint
			err := rs.Scan(&x.Name, &x.LSN, &x.TLI, &x.CreatedAt)
			b.RestorePoints = append(b.RestorePoints, x)
			return err
		})
		q("select issuer, subject, role, added_at from member where ref = $1 order by issuer, subject", func(rs pgx.Rows) error {
			var x carriedMember
			err := rs.Scan(&x.Issuer, &x.Subject, &x.Role, &x.AddedAt)
			b.Members = append(b.Members, x)
			return err
		})
		q("select enabled_at from mcp_project where ref = $1", func(rs pgx.Rows) error {
			b.MCPEnabledAt = new(time.Time)
			return rs.Scan(b.MCPEnabledAt)
		})
		q(`select id, issuer, subject, role, hash, created_at, expires_at, read_only from mcp_token where ref = $1 order by id`,
			func(rs pgx.Rows) error {
				var x carriedToken
				err := rs.Scan(&x.ID, &x.Issuer, &x.Subject, &x.Role, &x.Hash, &x.CreatedAt, &x.ExpiresAt, &x.ReadOnly)
				b.MCPTokens = append(b.MCPTokens, x)
				return err
			})
		q(`select v.issuer, v.subject, v.not_before from principal_revocation v
			where exists (select 1 from member m where m.ref = $1 and m.issuer = v.issuer and m.subject = v.subject)
			order by v.issuer, v.subject`, func(rs pgx.Rows) error {
			var x carriedRevoke
			err := rs.Scan(&x.Issuer, &x.Subject, &x.NotBefore)
			b.Revocations = append(b.Revocations, x)
			return err
		})
		return err
	})
	if err != nil {
		return nil, wrap(err)
	}
	dek, err := secrets.UnwrapDEK(r.k, ref, nonce, wrapped)
	if err != nil {
		return nil, fmt.Errorf("store: the DEK of %s does not open under this node's KEK: %w", ref, err)
	}
	b.DEK = dek
	out, err := json.Marshal(b)
	clear(dek)
	return out, err
}

// The bounds a project's row is held to whoever writes it: a create or a
// restart through the admin API, or an import from another node.
const (
	MinDiskQuotaMB   = 1024
	MaxDiskQuotaMB   = 1 << 24 // 16 TiB
	MaxUploadObjects = 1 << 24
	MaxUserRoles     = 16
	MinBPS, MaxBPS   = 1 << 20, 4 << 30 // an IO limit's bytes a second
	MinIOPS, MaxIOPS = 100, 100_000     // an IO limit's operations a second
	maxClusterMemMB  = 1 << 20
)

var (
	projectNameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}$`)
	userRoleRE    = regexp.MustCompile(`^[a-z_][a-z0-9_]{0,62}$`)
)

// ValidProjectName: 1 to 64 letters, digits, spaces, '.', '_' or '-',
// starting with a letter or digit.
func ValidProjectName(n string) bool { return projectNameRE.MatchString(n) }

// ValidUserRoles: at most MaxUserRoles lower-case identifiers, none reserved
// for the platform, none twice.
func ValidUserRoles(roles []string) error {
	if len(roles) > MaxUserRoles {
		return conflictf("at most %d user roles", MaxUserRoles)
	}
	for i, r := range roles {
		switch {
		case !userRoleRE.MatchString(r):
			return conflictf("user role %d is not a lower-case identifier of at most 63 characters", i+1)
		case jwtx.ForbiddenUserRole(r):
			return conflictf("user role %.64q is reserved for the platform", r)
		case slices.Contains(roles[:i], r):
			return conflictf("user role %.64q is listed twice", r)
		}
	}
	return nil
}

// ValidConfig holds a project's configuration to the bounds its writers
// keep: memory, disk quota, layout, upload budget and IO limits within
// range, an image only as the node's image lock names it at its version,
// and a max_connections that gives a share.
func ValidConfig(pc ProjectConfig) error {
	switch {
	case pc.MemMB < 1 || pc.MemMB > maxClusterMemMB:
		return conflictf("mem_mb %d outside 1 to %d", pc.MemMB, maxClusterMemMB)
	case pc.DiskQuotaMB < MinDiskQuotaMB || pc.DiskQuotaMB > MaxDiskQuotaMB:
		return conflictf("disk_quota_mb %d outside %d to %d", pc.DiskQuotaMB, MinDiskQuotaMB, MaxDiskQuotaMB)
	case pc.Layout < 0 || pc.Layout > 2:
		return conflictf("layout %d", pc.Layout)
	case pc.UploadMBPerDay < 0 || pc.UploadMBPerDay > MaxDiskQuotaMB || pc.UploadObjectsPerDay < 0 || pc.UploadObjectsPerDay > MaxUploadObjects:
		return conflictf("upload budget outside 0 to %d MiB and 0 to %d objects", MaxDiskQuotaMB, MaxUploadObjects)
	}
	if !pc.IO.inBounds() {
		return conflictf("io limits outside %d to %d bytes and %d to %d operations a second", MinBPS, MaxBPS, MinIOPS, MaxIOPS)
	}
	if pc.Image != "" || pc.ImageVersion != "" {
		locked, err := nodecfg.PostgresImages()
		if err != nil {
			return err
		}
		if v, ok := locked[pc.Image]; !ok || v != pc.ImageVersion {
			return conflictf("image %.80q at %.32q is not one this node's image lock names", pc.Image, pc.ImageVersion)
		}
	}
	_, err := ProjectShare(pc)
	return err
}

// inBounds: nil (the default), or every limit within its range.
func (l *IOLimits) inBounds() bool {
	return l == nil || l.ReadBPS >= MinBPS && l.ReadBPS <= MaxBPS && l.WriteBPS >= MinBPS && l.WriteBPS <= MaxBPS &&
		l.ReadIOPS >= MinIOPS && l.ReadIOPS <= MaxIOPS && l.WriteIOPS >= MinIOPS && l.WriteIOPS <= MaxIOPS
}

// strictInto decodes the JSON object raw into v, refusing anything else.
func strictInto(raw []byte, v any) error {
	if t := bytes.TrimLeft(raw, " \t\r\n"); len(t) == 0 || t[0] != '{' {
		return errors.New("not an object")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	return d.Decode(v)
}

// importSettings holds a carried settings document to the rules the admin
// API holds a new one to, and returns it as the store writes it. A document
// that enables Storage is refused: its objects are in no bundle.
func importSettings(raw json.RawMessage, c ProjectConfig) (json.RawMessage, error) {
	var ps ProjectSettings
	if err := strictInto(raw, &ps); err != nil {
		return nil, conflictf("settings: %.120s", err.Error())
	}
	if ps.Services.Storage != nil {
		return nil, conflictf("settings: the project uses Storage, whose objects no bundle carries")
	}
	if err := ps.Services.validate(); err != nil {
		return nil, err
	}
	mc := 120
	if v, ok := c.GUC["max_connections"]; ok {
		mc, _ = strconv.Atoi(v) // ProjectShare has checked it
	}
	// As the admin API: no node file and no node addresses — an allow list is
	// refused while network restrictions are not offered.
	if err := ps.Validate(nodecfg.Config{}, nil, mc); err != nil {
		return nil, err
	}
	return json.Marshal(ps)
}

// importAdmit holds carried service admissions to the shape AdmitService
// writes: an object of known services, each {"mem_mb","pids"} not negative.
func importAdmit(raw json.RawMessage) (json.RawMessage, error) {
	m := map[string]struct {
		MemMB int `json:"mem_mb"`
		Pids  int `json:"pids"`
	}{}
	if err := strictInto(raw, &m); err != nil {
		return nil, conflictf("svc_admit: %.120s", err.Error())
	}
	for k, v := range m {
		if !slices.Contains(Services, k) || v.MemMB < 0 || v.MemMB > math.MaxInt32 || v.Pids < 0 || v.Pids > math.MaxInt32 {
			return nil, conflictf("svc_admit: %.32q is no admission", k)
		}
	}
	return json.Marshal(m)
}

// check holds a body to what this node's own writers hold each row to,
// before anything is written. It drops expired MCP tokens (an issue deletes
// them first) and leaves the settings and admissions as the store writes
// them.
func (b *body) check(ref string, now time.Time) error {
	p := &b.Project
	switch {
	case b.Format != bodyFormat:
		return fmt.Errorf("store: import body of format %d, this build reads %d", b.Format, bodyFormat)
	case b.Schema > schemaVersion || b.Schema < 1:
		return fmt.Errorf("store: import body of schema %d, this build knows %d: upgrade this node first", b.Schema, schemaVersion)
	case !refRE.MatchString(ref):
		return ErrBadRef
	case b.Ref != ref || p.Ref != ref:
		return fmt.Errorf("%w: import body names %.32q and %.32q, not %s", ErrConflict, b.Ref, p.Ref, ref)
	case !setLabelRE.MatchString(b.Set) || b.BackupSet.Label != b.Set:
		return fmt.Errorf("%w: import body names set %.40q and carries %.40q", ErrConflict, b.Set, b.BackupSet.Label)
	case !segmentRE.MatchString(b.BackupSet.StartSegment) || !segmentRE.MatchString(b.BackupSet.StopSegment):
		return conflictf("set %s: segments %.32q to %.32q", b.Set, b.BackupSet.StartSegment, b.BackupSet.StopSegment)
	case !ValidProjectName(p.Name):
		return conflictf("project name %.80q", p.Name)
	}
	if err := ValidUserRoles(p.UserRoles); err != nil {
		return err
	}
	if err := ValidConfig(p.Config); err != nil {
		return err
	}
	if err := validShare(p.Conns); err != nil {
		return err
	}
	var err error
	if p.Settings, err = importSettings(p.Settings, p.Config); err != nil {
		return err
	}
	if p.SvcAdmit, err = importAdmit(p.SvcAdmit); err != nil {
		return err
	}
	if len(b.Members) > dashfile.MaxMembers {
		return conflictf("%d members, more than %d", len(b.Members), dashfile.MaxMembers)
	}
	members := make(map[[2]string]bool, len(b.Members))
	for _, m := range b.Members {
		k := [2]string{m.Issuer, m.Subject}
		if err := checkPrincipal(m.Issuer, m.Subject); err != nil {
			return err
		}
		if !roleOK(m.Role) || members[k] {
			return conflictf("member %.64q: role %.16q or listed twice", m.Subject, m.Role)
		}
		members[k] = true
	}
	live, per := b.MCPTokens[:0], map[[2]string]int{}
	for _, t := range b.MCPTokens {
		k := [2]string{t.Issuer, t.Subject}
		switch {
		case !t.ExpiresAt.After(now):
			continue
		case !members[k] || t.CreatedAt.Before(time.Unix(0, 0)) || !t.CreatedAt.Before(t.ExpiresAt):
			return conflictf("MCP token %.16q: of no member, or bad times", t.ID)
		}
		if per[k]++; per[k] > dashfile.MaxMCPTokensPerMember {
			return conflictf("more than %d MCP tokens of one member", dashfile.MaxMCPTokensPerMember)
		}
		live = append(live, t)
	}
	b.MCPTokens = live
	if len(live) > dashfile.MaxMCPTokens {
		return conflictf("%d MCP tokens, more than %d", len(live), dashfile.MaxMCPTokens)
	}
	revoked := map[[2]string]bool{}
	for _, v := range b.Revocations {
		k := [2]string{v.Issuer, v.Subject}
		switch {
		case !members[k]:
			return conflictf("a revocation of %.64q, no member of the project", v.Subject)
		case revoked[k]:
			return conflictf("two revocations of %.64q", v.Subject)
		case v.NotBefore.After(now):
			return conflictf("a revocation of %.64q dated after now", v.Subject)
		}
		revoked[k] = true
	}
	return nil
}

// maxImportBody bounds an import body: it travels inside a bundle.
const maxImportBody = fleet.MaxBundle

// ImportBody writes an exported body of ref in one transaction: the project
// row (this node's, importing, owner_epoch 0, generation 1), its DEK wrapped
// under this node's KEK, the secrets and keys as stored, a fresh backup_state
// row, then the timelines, gaps, restore points and the one set (not
// replicated, not listed: this node's first copy says so), the members, the
// MCP rows and the members' revocations (the later time wins) unless
// o.DropMembers. Every value is first held to what this node's own writers
// hold it to (check); a body of another ref than ref, of a newer schema, with
// trailing bytes, or whose secrets do not open under its DEK is refused.
// Over an existing row only one that left by a move or never served —
// moved, fenced, aborted, or purged after a move —, else ErrRefExists; such
// a row with an open operation or a queued or running backup job is
// ErrConflict, and so is a node at a dashboard file's caps. A purge that
// waits for a moved row is not such an operation: the import ends it.
func (r *Records) ImportBody(ctx context.Context, ref string, raw []byte, o ImportOptions) error {
	if len(raw) > maxImportBody {
		return fmt.Errorf("store: import body of %d bytes, above %d", len(raw), maxImportBody)
	}
	var b body
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&b); err != nil {
		return fmt.Errorf("store: import body: %.160s", err.Error())
	}
	defer clear(b.DEK)
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("store: import body: bytes after its value")
	}
	if err := b.check(ref, time.Now()); err != nil {
		return err
	}
	for _, sec := range b.Secrets {
		plain, err := secrets.Open(b.DEK, b.Ref, sec.Name, sec.Nonce, sec.Ciphertext)
		if err != nil {
			return fmt.Errorf("store: import body: secret %.64q does not open under its DEK", sec.Name)
		}
		clear(plain)
	}
	nonce, wrapped, err := secrets.WrapDEK(r.k, b.Ref, b.DEK)
	if err != nil {
		return err
	}
	return r.s.tx(ctx, func(tx pgx.Tx) error { return importTx(ctx, tx, b, o, nonce, wrapped) })
}

func importTx(ctx context.Context, tx pgx.Tx, b body, o ImportOptions, nonce, wrapped []byte) error {
	ref, p := b.Ref, b.Project
	var epoch int64
	var node string
	var nodes int
	if err := tx.QueryRow(ctx, "select (select epoch from cp_meta), min(id), count(*) from node").Scan(&epoch, &node, &nodes); err != nil || nodes != 1 {
		return fmt.Errorf("store: want exactly one node row, have %d (%v)", nodes, err)
	}
	var state, movedTo string
	err := tx.QueryRow(ctx, "select state, coalesce(moved_to, '') from project where ref = $1 for update", ref).Scan(&state, &movedTo)
	exists := err == nil
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	if exists {
		var mine bool // the row the caller's own import made
		if err := tx.QueryRow(ctx, "select exists (select 1 from operation where id = $1 and ref = $2 and kind = 'import' and state in "+openStates+")",
			o.OpID, ref).Scan(&mine); err != nil {
			return err
		}
		switch {
		case state == "moved", state == "fenced", state == "aborted", state == "purged" && movedTo != "", state == "importing" && mine:
		default:
			return fmt.Errorf("%w: project is %s", ErrRefExists, state)
		}
		// A purge that waits for a moved row is ended with the row it was queued
		// for: left open it would hold back every later operation of the ref,
		// the import's own among them, and then run on the imported row. One
		// that runs is counted below.
		if state == "moved" {
			if _, err := tx.Exec(ctx, `update operation set state = 'superseded', updated_at = now(),
					result = coalesce(result, '{}'::jsonb) || '{"superseded_by":"import"}'
				where ref = $1 and kind = 'purge' and state = 'pending'`, ref); err != nil {
				return err
			}
		}
		// Not counted: the caller's own operation, when it is an import.
		var open, jobs int
		if err := tx.QueryRow(ctx, `select (select count(*) from operation where ref = $1 and state in `+openStates+` and not (id = $2 and kind = 'import')),
			(select count(*) from backup_job where subject = $1 and state in ('queued', 'running'))`, ref, o.OpID).Scan(&open, &jobs); err != nil {
			return err
		}
		if open > 0 || jobs > 0 {
			return fmt.Errorf("%w: project %s has an open operation or a backup job queued or running", ErrConflict, ref)
		}
		if err := clearForImport(ctx, tx, ref); err != nil {
			return err
		}
	}
	roles := p.UserRoles
	if len(roles) == 0 {
		roles = []string{"authenticated"}
	}
	args := []any{ref, p.Name, node, epoch, p.Config.MemMB + postgrestMemMB, projectPids, normConfig(p.Config), roles, p.CreatedAt,
		p.Settings, p.Conns, p.SvcAdmit}
	q := `insert into project (ref, name, node_id, state, epoch, generation, applied_gen, mem_mb, pids,
			config, user_roles, created_at, settings, conns, svc_admit, owner_epoch)
		values ($1, $2, $3, 'importing', $4, 1, 0, $5, $6, $7, $8, $9, $10, $11, $12, 0) `
	if exists { // the row is locked: it is the one checked above
		q += `on conflict (ref) do update set name = excluded.name, node_id = excluded.node_id, state = excluded.state,
			epoch = excluded.epoch, generation = 1, applied_gen = 0,
			uid = case when project.state = 'importing' then project.uid end, -- placed by its own import: kept
			subnet_index = case when project.state = 'importing' then project.subnet_index end,
			mem_mb = excluded.mem_mb, pids = excluded.pids, config = excluded.config, user_roles = excluded.user_roles,
			created_at = excluded.created_at, settings = excluded.settings, conns = excluded.conns,
			svc_admit = excluded.svc_admit, owner_epoch = 0, deleted_at = null, purge_after = null, slot_op = null,
			read_only_since = null, rekey_pending = '[]', storage_read_only = false, storage_sign_kid = '',
			functions_asleep = false, moved_to = null, keep_until = null, admitted_epoch = 0`
	} else { // a row made meanwhile (a create of the ref) is never taken over
		q += `on conflict (ref) do nothing`
	}
	tag, err := tx.Exec(ctx, q, args...)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return fmt.Errorf("%w: project %s was created meanwhile", ErrRefExists, ref)
	}
	if _, err := tx.Exec(ctx, "insert into project_dek (ref, kek_id, nonce, wrapped) values ($1, $2, $3, $4)",
		ref, dekKEKID, nonce, wrapped); err != nil {
		return err
	}
	for _, x := range b.Secrets {
		if _, err := tx.Exec(ctx, "insert into secret (ref, name, nonce, ciphertext, created_at) values ($1, $2, $3, $4, $5)",
			ref, x.Name, x.Nonce, x.Ciphertext, x.CreatedAt); err != nil {
			return err
		}
	}
	for _, x := range b.Keys {
		if _, err := tx.Exec(ctx, "insert into project_key (ref, kid, class, jwk, created_at) values ($1, $2, $3, $4, $5)",
			ref, x.KID, x.Class, string(x.JWK), x.CreatedAt); err != nil {
			return err
		}
	}
	// The backup rows: a fresh backup_state as a create makes it, before what
	// references it.
	if _, err := tx.Exec(ctx, "insert into backup_state (subject, incarnation) values ($1, '1')", ref); err != nil {
		return err
	}
	slices.SortFunc(b.Timelines, func(a, c carriedTLI) int { return a.TLI - c.TLI })
	for _, x := range b.Timelines {
		st := x.State
		if st == "pending" { // its operation stayed behind: never promoted here
			st = "abandoned"
		}
		if _, err := tx.Exec(ctx, `insert into backup_timeline (subject, tli, state, created_at, launch)
			values ($1, $2, $3, $4, case when $3 = 'recorded' and $2 > 1 then nextval('backup_job_launch') else 0 end)`,
			ref, x.TLI, st, x.CreatedAt); err != nil {
			return err
		}
	}
	for _, x := range b.Gaps {
		if _, err := tx.Exec(ctx, `insert into backup_gap (subject, cause, first_segment, last_segment, detail, at)
			values ($1, $2, $3, $4, $5, $6)`, ref, x.Cause, detail(x.First), detail(x.Last), detail(x.Detail), x.At); err != nil {
			return err
		}
	}
	for _, x := range b.RestorePoints {
		if _, err := tx.Exec(ctx, "insert into restore_point (ref, name, lsn, tli, created_at) values ($1, $2, $3::pg_lsn, $4, $5)",
			ref, x.Name, x.LSN, x.TLI, x.CreatedAt); err != nil {
			return err
		}
	}
	// The set's job stayed behind; a done backup job stands for it here,
	// launched before anything this node runs for the project, never dated
	// after now. The set is neither replicated nor listed: those describe
	// this node's own off-site store, whose first complete copy sets both.
	s := b.BackupSet
	var job int64
	if err := tx.QueryRow(ctx, `insert into backup_job (subject, lane, kind, state, deadline_s, created_at, started_at, finished_at, launch)
		values ($1, 'backup', 'backup', 'done', 1, least($2, now()), least($2, now()), least($3, now()), nextval('backup_job_launch')) returning id`,
		ref, s.StartAt, s.StopAt).Scan(&job); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `insert into backup_set (subject, label, tli, start_segment, stop_segment, start_lsn, stop_lsn,
			start_at, stop_at, job_id)
		values ($1, $2, $3, $4, $5, $6::pg_lsn, $7::pg_lsn, $8, $9, $10)`,
		ref, s.Label, s.TLI, s.StartSegment, s.StopSegment, s.StartLSN, s.StopLSN, s.StartAt, s.StopAt, job); err != nil {
		return err
	}
	if o.DropMembers {
		return nil
	}
	// The node's caps of a dashboard file, under the lock member adds take.
	if _, err := tx.Exec(ctx, "select pg_advisory_xact_lock($1, hashtext($2))", lockClassNode, node); err != nil {
		return err
	}
	var rows, tokens int
	if err := tx.QueryRow(ctx, `select (select count(*) from member m join project p using (ref)
			where p.node_id = $1 and p.state not in ('deleted', 'purged', 'aborted')),
		(select count(*) from mcp_token t join project p using (ref) where p.node_id = $1 and t.expires_at > now())`, node).Scan(&rows, &tokens); err != nil {
		return err
	}
	if rows+len(b.Members) > dashfile.MaxMemberRows || tokens+len(b.MCPTokens) > dashfile.MaxMCPTokenRows {
		return conflictf("the node would hold more members (%d) or MCP tokens (%d) than a dashboard file carries",
			rows+len(b.Members), tokens+len(b.MCPTokens))
	}
	for _, x := range b.Members {
		if _, err := tx.Exec(ctx, "insert into member (ref, issuer, subject, role, added_at) values ($1, $2, $3, $4, $5)",
			ref, x.Issuer, x.Subject, x.Role, x.AddedAt); err != nil {
			return err
		}
	}
	if b.MCPEnabledAt != nil {
		if _, err := tx.Exec(ctx, "insert into mcp_project (ref, enabled_at) values ($1, $2)", ref, *b.MCPEnabledAt); err != nil {
			return err
		}
	}
	for _, x := range b.MCPTokens {
		if _, err := tx.Exec(ctx, `insert into mcp_token (id, ref, issuer, subject, role, hash, created_at, expires_at, read_only)
			values ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
			x.ID, ref, x.Issuer, x.Subject, x.Role, x.Hash, x.CreatedAt, x.ExpiresAt, x.ReadOnly); err != nil {
			return err
		}
	}
	if len(b.Revocations) == 0 && len(b.MCPTokens) == 0 {
		return nil
	}
	// The revocations of the project's members, as Revoke takes one: one
	// revoker at a time, the expired ones gone first, the node's cap kept.
	// With tokens and no revocation carried the lock is taken all the same:
	// a revocation this node holds, or takes meanwhile, ends a carried token.
	if _, err := tx.Exec(ctx, "lock table principal_revocation in exclusive mode"); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, "delete from principal_revocation where not_before <= now() - $1 * interval '1 second'", MaxSessionSeconds); err != nil {
		return err
	}
	iss, subs, ats := make([]string, 0, len(b.Revocations)), make([]string, 0, len(b.Revocations)), make([]time.Time, 0, len(b.Revocations))
	for _, v := range b.Revocations {
		iss, subs, ats = append(iss, v.Issuer), append(subs, v.Subject), append(ats, v.NotBefore)
	}
	var n, fresh int
	if err := tx.QueryRow(ctx, `select (select count(*) from principal_revocation),
		(select count(*) from unnest($1::text[], $2::text[]) as i(issuer, subject)
			where not exists (select 1 from principal_revocation v where v.issuer = i.issuer and v.subject = i.subject))`,
		iss, subs).Scan(&n, &fresh); err != nil {
		return err
	}
	if n+fresh > dashfile.MaxRevocations {
		return conflictf("the node would hold more live revocations (%d) than a dashboard file carries", n+fresh)
	}
	if _, err := tx.Exec(ctx, `insert into principal_revocation (issuer, subject, not_before)
		select * from unnest($1::text[], $2::text[], $3::timestamptz[])
		on conflict (issuer, subject) do update set not_before = greatest(principal_revocation.not_before, excluded.not_before)`,
		iss, subs, ats); err != nil {
		return err
	}
	// A token made before its member's revocation goes, as Revoke removes it:
	// a carried revocation's, or one this node already held.
	_, err = tx.Exec(ctx, `delete from mcp_token t using principal_revocation v
		where t.ref = $1 and v.issuer = t.issuer and v.subject = t.subject and t.created_at < v.not_before`, ref)
	return err
}

// clearForImport removes what an earlier life of ref left here among the
// rows an import writes. The row itself, its operations, audit and tokens
// stay; foreign_object is LoadRecord's, per location.
func clearForImport(ctx context.Context, tx pgx.Tx, ref string) error {
	for _, q := range []string{
		"delete from mcp_token where ref = $1",
		"delete from mcp_project where ref = $1",
		"delete from member where ref = $1",
		"delete from restore_point where ref = $1",
		"delete from readonly_cleanup where ref = $1",
		"delete from function where ref = $1",
		"delete from secret where ref = $1",
		"delete from project_key where ref = $1",
		"delete from project_dek where ref = $1",
		"delete from backup_set where subject = $1",
		"delete from backup_job where subject = $1",
		"delete from backup_timeline where subject = $1",
		"delete from backup_gap where subject = $1",
		"delete from backup_notice where subject = $1",
		"delete from offsite_object where subject = $1",
		"delete from offsite_info_version where subject = $1",
		"delete from backup_state where subject = $1",
	} {
		if _, err := tx.Exec(ctx, q, ref); err != nil {
			return err
		}
	}
	return nil
}

// recordInfo is the tree of each info file under the repository.
var recordInfo = map[string]string{"archive.info": "archive", "archive.info.copy": "archive",
	"backup.info": "backup", "backup.info.copy": "backup"}

// WriteRecord writes the record of ref's set to w and returns its hash and
// rows: the plan rows, in byte order of the key, of the set's files (and
// those of the full a differential names), every history file, every
// archive file from the set's start segment on, and the newest recorded
// version of each info file (its size: the bound of its kind). The set must
// be completely off-site. Above fleet.MaxRecordRows or fleet.MaxRecord, or
// with a row the target cannot fetch (ErrRecordUnhashed), it is refused, and
// nothing is written.
func (r *Records) WriteRecord(ctx context.Context, ref, set string, w io.Writer) (fleet.Hash, int, error) {
	var h fleet.Hash
	rows, err := r.recordRows(ctx, ref, set)
	if err != nil {
		return h, 0, err
	}
	var buf bytes.Buffer
	if err := jobio.WritePlan(&buf, rows); err != nil {
		return h, 0, err
	}
	if buf.Len() > fleet.MaxRecord {
		return h, 0, fmt.Errorf("store: the record of %s set %s holds %d bytes, above %d", ref, set, buf.Len(), fleet.MaxRecord)
	}
	h = sha256.Sum256(buf.Bytes())
	if _, err := w.Write(buf.Bytes()); err != nil {
		return fleet.Hash{}, 0, err
	}
	return h, len(rows), nil
}

// ErrRecordUnhashed: a row of the set's record has no hash or no version id
// (the set's off-site rows were rebuilt from a listing). The target's fetch
// refuses such a row, so no record of the set is written.
var ErrRecordUnhashed = errors.New("store: an off-site row of the set has no hash or version id (rebuilt from a listing): take a new full backup first")

// CheckRecord answers, without writing a record, whether WriteRecord would
// write one of ref's set: nil, ErrRecordUnhashed (wrapped, naming the first
// such key), or the error WriteRecord would return before writing (a set
// not completely off-site, too many rows).
func (r *Records) CheckRecord(ctx context.Context, ref, set string) error {
	_, err := r.recordRows(ctx, ref, set)
	return err
}

// recordRows collects the record's rows of ref's set in byte order of the key.
func (r *Records) recordRows(ctx context.Context, ref, set string) ([]jobio.PlanRow, error) {
	bs, err := r.s.GetBackupState(ctx, ref)
	if err != nil {
		return nil, err
	}
	stanza := ref + "-" + bs.Incarnation
	var start string
	if err := r.s.pool.QueryRow(ctx, `select start_segment from backup_set where subject = $1 and label = $2
		and listed_at is not null and offsite_removed_at is null`, ref, set).Scan(&start); err != nil {
		return nil, wrap(err)
	}
	if len(start) != 24 {
		return nil, fmt.Errorf("store: set %s starts at %.32q", set, start)
	}
	full, _, _ := strings.Cut(set, "_")
	var rows []jobio.PlanRow
	add := func(key, version string, sum []byte, size int64) error {
		if len(sum) != 32 || version == "" {
			return fmt.Errorf("%w (%.120s)", ErrRecordUnhashed, key)
		}
		if len(rows) >= fleet.MaxRecordRows {
			return fmt.Errorf("store: the record of %s set %s holds more than %d rows", ref, set, fleet.MaxRecordRows)
		}
		rows = append(rows, jobio.PlanRow{Key: key, VersionID: version, SHA256: hex.EncodeToString(sum), Size: size})
		return nil
	}
	err = r.s.ObjectRows(ctx, ref, func(o ObjectRow) error {
		k, _, label, ok := walname.RepoPath(stanza, o.Key)
		switch {
		case !ok || k == walname.Info:
			return nil
		case k == walname.History:
		case k == walname.Segment || k == walname.Label:
			if path.Base(o.Key)[8:24] < start[8:] {
				return nil
			}
		default:
			if label != set && label != full {
				return nil
			}
		}
		return add(o.Key, o.VersionID, o.SHA256, o.Size)
	})
	if err != nil {
		return nil, err
	}
	vs, err := r.s.pool.Query(ctx, `select distinct on (name) name, version_id, sha256 from offsite_info_version
		where subject = $1 order by name, uploaded_at desc, version_id desc`, ref)
	if err != nil {
		return nil, wrap(err)
	}
	var name, ver string
	var sum []byte
	if _, err := pgx.ForEachRow(vs, []any{&name, &ver, &sum}, func() error {
		tree, ok := recordInfo[name]
		if !ok {
			return nil
		}
		return add(tree+"/"+stanza+"/"+name, ver, sum, bklimit.SmallMax)
	}); err != nil {
		return nil, wrap(err)
	}
	slices.SortFunc(rows, func(a, b jobio.PlanRow) int { return strings.Compare(a.Key, b.Key) })
	return rows, nil
}

// LoadRecord reads a record of ref from rd and, only when its bytes hash to
// want, replaces foreign_object's rows of (ref, loc) with it in one
// transaction. Rows out of strict byte order of the key, more than
// fleet.MaxRecordRows rows or fleet.MaxRecord bytes, a malformed line or
// another hash are refused, and nothing changes.
func (r *Records) LoadRecord(ctx context.Context, ref, loc string, rd io.Reader, want fleet.Hash) (int, error) {
	hw := sha256.New()
	cr := &countReader{r: io.TeeReader(io.LimitReader(rd, fleet.MaxRecord+1), hw)}
	var keys, versions []string
	var sums [][]byte
	var sizes []int64
	err := jobio.ReadPlan(cr, func(p jobio.PlanRow) error {
		switch {
		case len(keys) >= fleet.MaxRecordRows:
			return fmt.Errorf("more than %d rows", fleet.MaxRecordRows)
		case len(keys) > 0 && p.Key <= keys[len(keys)-1]:
			return fmt.Errorf("row %.64q out of key order", p.Key)
		case p.Size < 0:
			return fmt.Errorf("row %.64q of size %d", p.Key, p.Size)
		}
		var sum []byte
		if p.SHA256 != "" {
			var err error
			if sum, err = hex.DecodeString(p.SHA256); err != nil {
				return err
			}
		}
		keys, versions, sums, sizes = append(keys, p.Key), append(versions, p.VersionID), append(sums, sum), append(sizes, p.Size)
		return nil
	})
	if err == nil && cr.n > fleet.MaxRecord {
		err = fmt.Errorf("more than %d bytes", fleet.MaxRecord)
	}
	if err == nil && fleet.Hash(hw.Sum(nil)) != want {
		err = errors.New("its hash is not the one named")
	}
	if err != nil {
		return 0, fmt.Errorf("store: record of %s refused: %w", ref, err)
	}
	err = r.s.tx(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "delete from foreign_object where subject = $1 and loc = $2", ref, loc); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `insert into foreign_object (subject, loc, key, version_id, sha256, size)
			select $1, $2, * from unnest($3::text[], $4::text[], $5::bytea[], $6::bigint[])`, ref, loc, keys, versions, sums, sizes)
		return err
	})
	if err != nil {
		return 0, err
	}
	return len(keys), nil
}

type countReader struct {
	r io.Reader
	n int64
}

func (c *countReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}
