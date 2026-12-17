package store

import (
	"context"
	"fmt"
	"strconv"
	"time"

	"github.com/Amphoze/supapace/internal/authcfg"
)

// NodeSMTPSealName is the name the node's mailer password is sealed under
// with the node key (secrets.SealNode): the writer seals, the store keeps
// the sealed bytes only.
const NodeSMTPSealName = "node-smtp"

// NodeSMTP is the node's default mailer: the SMTP account a project's Auth
// server sends through when the project's own settings name no SMTP_HOST.
// Password is sealed (NodeSMTPSealName).
type NodeSMTP struct {
	Host       string
	Port       int // 465 or 587
	User       string
	Password   []byte
	From       string // the sender address
	SenderName string // may be empty
	UpdatedAt  time.Time
}

// Bounds of the sealed password: the 12-byte nonce and 16-byte tag around 1
// to 1024 bytes (authcfg's bound of a secret).
const minSealedSMTP, maxSealedSMTP = 12 + 16 + 1, 12 + 16 + 1024

// Config is the mailer as the Auth settings it supplies (authcfg.MailerKeys
// but SMTP_PASS, which is sealed).
func (m NodeSMTP) Config() authcfg.Config {
	return authcfg.Config{"SMTP_HOST": m.Host, "SMTP_PORT": strconv.Itoa(m.Port), "SMTP_USER": m.User,
		"SMTP_ADMIN_EMAIL": m.From, "SMTP_SENDER_NAME": m.SenderName}
}

// SetNodeSMTP stores m as the node's mailer, replacing any. Each field is
// held to the Auth settings' rule of its key; host, user and sender address
// are required, and the sealed password's length is bounded.
func (s *Store) SetNodeSMTP(ctx context.Context, m NodeSMTP) error {
	if err := authcfg.Validate(m.Config()); err != nil {
		return fmt.Errorf("%w: node mailer: %w", ErrConflict, err)
	}
	if m.Host == "" || m.User == "" || m.From == "" {
		return conflictf("node mailer: host, user and sender address are required")
	}
	if len(m.Password) < minSealedSMTP || len(m.Password) > maxSealedSMTP {
		return conflictf("node mailer: the sealed password is %d bytes, not %d to %d", len(m.Password), minSealedSMTP, maxSealedSMTP)
	}
	_, err := s.pool.Exec(ctx, `insert into node_smtp (host, port, username, password, from_addr, sender_name)
		values ($1, $2, $3, $4, $5, $6)
		on conflict (singleton) do update set host = excluded.host, port = excluded.port, username = excluded.username,
			password = excluded.password, from_addr = excluded.from_addr, sender_name = excluded.sender_name, updated_at = now()`,
		m.Host, m.Port, m.User, m.Password, m.From, m.SenderName)
	return wrap(err)
}

// GetNodeSMTP is the node's mailer; ErrNotFound while none is set.
func (s *Store) GetNodeSMTP(ctx context.Context) (NodeSMTP, error) {
	var m NodeSMTP
	err := s.pool.QueryRow(ctx, "select host, port, username, password, from_addr, sender_name, updated_at from node_smtp").
		Scan(&m.Host, &m.Port, &m.User, &m.Password, &m.From, &m.SenderName, &m.UpdatedAt)
	return m, wrap(err)
}

// ClearNodeSMTP removes the node's mailer; cleared reports whether one was set.
func (s *Store) ClearNodeSMTP(ctx context.Context) (cleared bool, err error) {
	tag, err := s.pool.Exec(ctx, "delete from node_smtp")
	return err == nil && tag.RowsAffected() > 0, wrap(err)
}
