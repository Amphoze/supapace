// Package rtadmin is the client of the shared Realtime's management API: its
// health, and a project's tenant row — read, written, deleted — each call
// over one connection the caller's dial makes (from inside the container's
// own network namespace).
//
// An answer is hostile input: at most 64 KiB of it is read, under a deadline
// of the call's own. Only the status is used, but for the one body read (a
// tenant's limits). No error carries any part of an answer, the token, the
// API secret or a tenant's password.
package rtadmin

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"strconv"
	"time"
)

// maxAnswer bounds what is read of an answer, status line and headers included.
const maxAnswer = 64 << 10

// Bounds of a whole call, dial included. Writing a new tenant runs Realtime's
// migration check against the project's database, which it bounds at 50 s.
const (
	healthBound = 5 * time.Second
	readBound   = 15 * time.Second
	PutBound    = 60 * time.Second
	deleteBound = 30 * time.Second
)

// The limits every tenant row carries beside its socket cap.
const (
	MaxChannels  = 100  // channels a client
	MaxPayloadKB = 3000 // KiB a message
)

// Login and database the tenant row names: Realtime's own login on the
// project's database.
const (
	login    = "supapace_realtime"
	database = "postgres"
)

var (
	ErrRefused     = errors.New("rtadmin: the call was refused")       // a 4xx: the status alone is in the message
	ErrUnavailable = errors.New("rtadmin: no answer within the bound") // dial, deadline, 5xx, a malformed answer
)

var refRE = regexp.MustCompile(`^[a-z0-9]{20}$`)

// Client calls the management API.
type Client struct {
	dial   func(context.Context) (net.Conn, error)
	secret []byte
}

// New returns a client that opens each call's connection with dial and signs
// its token with apiSecret. apiSecret is kept, not copied.
func New(dial func(context.Context) (net.Conn, error), apiSecret []byte) *Client {
	return &Client{dial: dial, secret: apiSecret}
}

// token is an HS256 JWT over secret whose only claim is exp, 60 s after now.
func token(secret []byte, now time.Time) string {
	enc := base64.RawURLEncoding
	s := enc.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`)) + "." +
		enc.EncodeToString(fmt.Appendf(nil, `{"exp":%d}`, now.Unix()+60))
	m := hmac.New(sha256.New, secret)
	m.Write([]byte(s))
	return s + "." + enc.EncodeToString(m.Sum(nil))
}

// Tenant is the row of one project: its public key set (no shared secret),
// its socket cap, and the wire proxy's address and the project's port of the
// proxy's class, where Realtime reaches the project's database as its login.
type Tenant struct {
	Ref        string
	JWKS       json.RawMessage
	MaxSockets int
	DBHost     netip.Addr
	DBPort     int
	DBPassword string
}

// String names the tenant without its password.
func (t Tenant) String() string { return "rtadmin.Tenant{" + t.Ref + "}" }

func (t Tenant) GoString() string { return t.String() }

func (t Tenant) Format(f fmt.State, _ rune) { io.WriteString(f, t.String()) }

// Body is the request document of t, or an error for a ref, key set, cap,
// address or port that is not one.
func (t Tenant) Body() ([]byte, error) {
	if !refRE.MatchString(t.Ref) {
		return nil, fmt.Errorf("rtadmin: %q is not a project ref", t.Ref)
	}
	var ks struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(t.JWKS, &ks); err != nil || len(ks.Keys) == 0 {
		return nil, errors.New("rtadmin: the key set is not a JSON key set with a key")
	}
	if t.MaxSockets < 1 || !t.DBHost.Is4() || t.DBPort < 1 || t.DBPort > 65535 || t.DBPassword == "" {
		return nil, errors.New("rtadmin: a tenant needs a socket cap, an IPv4 address, a port and a password")
	}
	type settings struct {
		Host     string `json:"db_host"`
		Port     string `json:"db_port"`
		Name     string `json:"db_name"`
		User     string `json:"db_user"`
		Password string `json:"db_password"`
		Region   string `json:"region"`
		SSL      bool   `json:"ssl_enforced"`
		PollMS   int    `json:"poll_interval_ms"`
	}
	type ext struct {
		Type     string   `json:"type"`
		Settings settings `json:"settings"`
	}
	type row struct {
		ExternalID  string          `json:"external_id"`
		Name        string          `json:"name"`
		JWKS        json.RawMessage `json:"jwt_jwks"`
		MaxUsers    int             `json:"max_concurrent_users"`
		MaxChannels int             `json:"max_channels_per_client"`
		MaxPayload  int             `json:"max_payload_size_in_kb"`
		Extensions  []ext           `json:"extensions"`
	}
	return json.Marshal(struct {
		Tenant row `json:"tenant"`
	}{row{t.Ref, t.Ref, t.JWKS, t.MaxSockets, MaxChannels, MaxPayloadKB, []ext{{"postgres_cdc_rls",
		settings{t.DBHost.String(), strconv.Itoa(t.DBPort), database, login, t.DBPassword, "local", false, 100}}}}})
}

// Registered is what a read of a tenant row returns: its two limits.
type Registered struct {
	MaxSockets, MaxChannels int
}

// Health asks Realtime's health endpoint (which reads no token).
func (c *Client) Health(ctx context.Context) error {
	_, err := c.call(ctx, healthBound, http.MethodGet, "/healthcheck", nil, false)
	return err
}

// Get reads the tenant row of ref; ok is false when there is none.
func (c *Client) Get(ctx context.Context, ref string) (r Registered, ok bool, err error) {
	if !refRE.MatchString(ref) {
		return Registered{}, false, fmt.Errorf("rtadmin: %q is not a project ref", ref)
	}
	b, err := c.call(ctx, readBound, http.MethodGet, "/api/tenants/"+ref, nil, true)
	if Status(err) == http.StatusNotFound {
		return Registered{}, false, nil
	}
	if err != nil {
		return Registered{}, false, err
	}
	var doc struct {
		Data *struct {
			ExternalID  string `json:"external_id"`
			MaxUsers    *int   `json:"max_concurrent_users"`
			MaxChannels *int   `json:"max_channels_per_client"`
		} `json:"data"`
	}
	if json.Unmarshal(b, &doc) != nil || doc.Data == nil || doc.Data.ExternalID != ref {
		return Registered{}, false, fmt.Errorf("%w: the tenant row is not the expected document", ErrUnavailable)
	}
	if doc.Data.MaxUsers != nil {
		r.MaxSockets = *doc.Data.MaxUsers
	}
	if doc.Data.MaxChannels != nil {
		r.MaxChannels = *doc.Data.MaxChannels
	}
	return r, true, nil
}

// Put creates or replaces the tenant row of t (PUT /api/tenants/<ref>).
// Creating one also runs Realtime's migration check under the row's login;
// with a login that may not run migrations the answer is 401 although the row
// is written: the caller reads it back (Get).
func (c *Client) Put(ctx context.Context, t Tenant) error {
	body, err := t.Body()
	if err != nil {
		return err
	}
	_, err = c.call(ctx, PutBound, http.MethodPut, "/api/tenants/"+t.Ref, body, false)
	return err
}

// PutKeys writes the key set alone into the tenant row of ref, which must be
// there: limits and the database's settings stay as they are. Realtime ends
// the project's sockets and database sessions when the set differs from the
// row's. For a ref without a row Realtime writes nothing and answers an error.
func (c *Client) PutKeys(ctx context.Context, ref string, jwks json.RawMessage) error {
	if !refRE.MatchString(ref) {
		return fmt.Errorf("rtadmin: %q is not a project ref", ref)
	}
	var ks struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(jwks, &ks); err != nil || len(ks.Keys) == 0 {
		return errors.New("rtadmin: the key set is not a JSON key set with a key")
	}
	body, err := json.Marshal(map[string]map[string]json.RawMessage{"tenant": {"jwt_jwks": jwks}})
	if err != nil {
		return err
	}
	_, err = c.call(ctx, PutBound, http.MethodPut, "/api/tenants/"+ref, body, false)
	return err
}

// Delete deletes the tenant row of ref, its sockets and its sessions; nil when
// there is none.
func (c *Client) Delete(ctx context.Context, ref string) error {
	if !refRE.MatchString(ref) {
		return fmt.Errorf("rtadmin: %q is not a project ref", ref)
	}
	_, err := c.call(ctx, deleteBound, http.MethodDelete, "/api/tenants/"+ref, nil, false)
	if Status(err) == http.StatusNotFound {
		return nil
	}
	return err
}

// Reload has Realtime stop the database-changes processes of ref's tenant,
// end its database sessions and drop its sockets (POST
// /api/tenants/<ref>/reload): clients reconnect, and the first subscriber
// to database changes starts them again, which removes every subscription
// row as Realtime's login. nil when there is no row.
func (c *Client) Reload(ctx context.Context, ref string) error {
	if !refRE.MatchString(ref) {
		return fmt.Errorf("rtadmin: %q is not a project ref", ref)
	}
	_, err := c.call(ctx, deleteBound, http.MethodPost, "/api/tenants/"+ref+"/reload", nil, false)
	if Status(err) == http.StatusNotFound {
		return nil
	}
	return err
}

// Status is the HTTP status of an answer err reports, 0 for any other error.
func Status(err error) int {
	var s statusError
	if errors.As(err, &s) {
		return s.code
	}
	return 0
}

// statusError is an answer's status that is not a success.
type statusError struct {
	kind error
	code int
}

func (e statusError) Error() string { return fmt.Sprintf("%v: status %d", e.kind, e.code) }
func (e statusError) Unwrap() error { return e.kind }

// call makes one request on a connection of its own, under bound and ctx, and
// returns nil for a 2xx answer, with its body when keep is set.
func (c *Client) call(ctx context.Context, bound time.Duration, method, path string, body []byte, keep bool) ([]byte, error) {
	if len(c.secret) == 0 {
		return nil, errors.New("rtadmin: no API secret")
	}
	ctx, cancel := context.WithTimeout(ctx, bound)
	defer cancel()
	conn, err := c.dial(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	if d, ok := ctx.Deadline(); ok {
		conn.SetDeadline(d)
	}
	req, err := http.NewRequest(method, "http://127.0.0.1"+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Close = true
	req.Header.Set("Authorization", "Bearer "+token(c.secret, time.Now()))
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if err := req.Write(conn); err != nil {
		return nil, fmt.Errorf("%w: the request was not sent: %w", ErrUnavailable, ended(ctx))
	}
	// Errors of the answer's reading are not wrapped: they can quote it.
	lr := &io.LimitedReader{R: conn, N: maxAnswer}
	resp, err := http.ReadResponse(bufio.NewReader(lr), req)
	if err != nil {
		return nil, fmt.Errorf("%w: no well-formed answer: %w", ErrUnavailable, ended(ctx))
	}
	var kept []byte
	if keep {
		kept, err = io.ReadAll(resp.Body)
	} else {
		_, err = io.Copy(io.Discard, resp.Body)
	}
	switch code := resp.StatusCode; {
	case code >= 200 && code < 300:
		if keep && err != nil {
			return nil, fmt.Errorf("%w: the answer was cut: %w", ErrUnavailable, ended(ctx))
		}
		return kept, nil
	case code >= 400 && code < 500:
		return nil, statusError{ErrRefused, code}
	default:
		return nil, statusError{ErrUnavailable, code}
	}
}

// ended names the context's end, or nothing more.
func ended(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return errors.New("the connection ended")
}
