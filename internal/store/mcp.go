package store

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Amphoze/supapace/internal/dashfile"
)

// The project MCP endpoint: the project's switch and its members' tokens. A
// token is kept as the SHA-256 of its text, in the role its member held when
// it was issued; a change of that member's role or its removal deletes it
// (changeMemberTx), and so does turning the switch off.

// MCPToken is one token's row; the hash never leaves the store but in the
// dashboard file.
type MCPToken struct {
	ID, Ref, Issuer, Subject, Role string
	Hash                           []byte
	CreatedAt, ExpiresAt           time.Time
	ReadOnly                       bool // fixed at issue: the token cannot write, whatever its role
}

// SetMCP turns a project's MCP switch on or off. On needs a project in state
// active, restarting or restoring; off deletes the project's tokens. No
// project is ErrNotFound.
func (s *Store) SetMCP(ctx context.Context, ref string, on bool) error {
	return s.tx(ctx, func(tx pgx.Tx) error {
		var state string
		if err := tx.QueryRow(ctx, "select state from project where ref = $1 for update", ref).Scan(&state); err != nil {
			return err
		}
		if !on {
			if _, err := tx.Exec(ctx, "delete from mcp_token where ref = $1", ref); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, "delete from mcp_project where ref = $1", ref)
			return err
		}
		if state != "active" && state != "restarting" && state != "restoring" {
			return conflictf("project is %s", state)
		}
		_, err := tx.Exec(ctx, "insert into mcp_project (ref) values ($1) on conflict do nothing", ref)
		return err
	})
}

// MCPOn reports whether the project's MCP switch is on.
func (s *Store) MCPOn(ctx context.Context, ref string) (bool, error) {
	var on bool
	err := s.pool.QueryRow(ctx, "select exists (select 1 from mcp_project where ref = $1)", ref).Scan(&on)
	return on, wrap(err)
}

// IssueMCPToken stores a token of the member (t.Ref, t.Issuer, t.Subject) in
// the role the member holds now, which it returns. The switch must be on
// (ErrConflict), the principal a member (ErrNotFound); the project's expired
// tokens are deleted first, and a project at dashfile.MaxMCPTokens live tokens
// or a node at dashfile.MaxMCPTokenRows is ErrConflict.
func (s *Store) IssueMCPToken(ctx context.Context, t MCPToken) (role string, err error) {
	if err := checkPrincipal(t.Issuer, t.Subject); err != nil {
		return "", err
	}
	err = s.tx(ctx, func(tx pgx.Tx) error {
		var node string
		var on bool
		if err := tx.QueryRow(ctx, `select p.node_id, exists (select 1 from mcp_project m where m.ref = p.ref)
			from project p where p.ref = $1 for update`, t.Ref).Scan(&node, &on); err != nil {
			return err
		}
		if !on {
			return conflictf("the project's MCP endpoint is off")
		}
		if err := tx.QueryRow(ctx, "select role from member where ref = $1 and issuer = $2 and subject = $3 for share",
			t.Ref, t.Issuer, t.Subject).Scan(&role); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "delete from mcp_token where ref = $1 and expires_at <= now()", t.Ref); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "select pg_advisory_xact_lock($1, hashtext($2))", lockClassNode, node); err != nil {
			return err
		}
		var own, mine, all int
		if err := tx.QueryRow(ctx, `select count(*) filter (where t.ref = $1 and t.issuer = $3 and t.subject = $4),
			count(*) filter (where t.ref = $1), count(*) from mcp_token t join project p using (ref)
			where p.node_id = $2 and t.expires_at > now()`, t.Ref, node, t.Issuer, t.Subject).Scan(&own, &mine, &all); err != nil {
			return err
		}
		switch {
		case own >= dashfile.MaxMCPTokensPerMember:
			return conflictf("the member has %d tokens of this project, the most it may hold; revoke one", own)
		case mine >= dashfile.MaxMCPTokens:
			return conflictf("the project has the most tokens a dashboard file carries (%d); revoke one", dashfile.MaxMCPTokens)
		case all >= dashfile.MaxMCPTokenRows:
			return conflictf("the node has the most tokens a dashboard file carries (%d)", dashfile.MaxMCPTokenRows)
		}
		_, err := tx.Exec(ctx, `insert into mcp_token (id, ref, issuer, subject, role, hash, expires_at, read_only)
			values ($1, $2, $3, $4, $5, $6, $7, $8)`, t.ID, t.Ref, t.Issuer, t.Subject, role, t.Hash, t.ExpiresAt, t.ReadOnly)
		return err
	})
	return role, err
}

// ListMCPTokens is a project's tokens by creation, expired ones included,
// without their hashes.
func (s *Store) ListMCPTokens(ctx context.Context, ref string) ([]MCPToken, error) {
	rows, err := s.pool.Query(ctx, `select id, ref, issuer, subject, role, ''::bytea, created_at, expires_at, read_only
		from mcp_token where ref = $1 order by created_at, id`, ref)
	if err != nil {
		return nil, wrap(err)
	}
	ts, err := pgx.CollectRows(rows, pgx.RowToStructByPos[MCPToken])
	return ts, wrap(err)
}

// RevokeMCPToken deletes a project's token; none is ErrNotFound.
func (s *Store) RevokeMCPToken(ctx context.Context, ref, id string) error {
	tag, err := s.pool.Exec(ctx, "delete from mcp_token where ref = $1 and id = $2", ref, id)
	if err == nil && tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return wrap(err)
}

// MCPTokenRow is a project's token by id, without its hash, expired or not;
// none is ErrNotFound. The dashboard socket reads it on every MCP request.
func (s *Store) MCPTokenRow(ctx context.Context, ref, id string) (MCPToken, error) {
	rows, err := s.pool.Query(ctx, `select id, ref, issuer, subject, role, ''::bytea, created_at, expires_at, read_only
		from mcp_token where ref = $1 and id = $2`, ref, id)
	if err != nil {
		return MCPToken{}, wrap(err)
	}
	t, err := pgx.CollectExactlyOneRow(rows, pgx.RowToStructByPos[MCPToken])
	return t, wrap(err)
}
