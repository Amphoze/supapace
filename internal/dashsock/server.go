package dashsock

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Amphoze/supapace/internal/dashcfg"
	"github.com/Amphoze/supapace/internal/dashtok"
	"github.com/Amphoze/supapace/internal/jwtx"
	"github.com/Amphoze/supapace/internal/nodecfg"
	"github.com/Amphoze/supapace/internal/pgconf"
	"github.com/Amphoze/supapace/internal/poolcfg"
)

// Members answers the role a principal holds in a project's own table. Any
// error but the end of the request's context is read as "no such member".
type Members interface {
	MemberRole(ctx context.Context, ref, issuer, subject string) (string, error)
}

// Facts is what the control plane knows of a project placed on this node.
type Facts struct {
	Name, State string
	Generation  int64
	SubnetIndex int
	Services    Services // the services the project has on
	MCP         bool     // the MCP endpoint is on, at the node and at the project
}

// Projects reads a project's facts and secrets.
type Projects interface {
	Facts(ctx context.Context, ref string) (Facts, error) // ErrNotHere: unknown, not placed on this node, or not live
	Passwords(ctx context.Context, ref string) (rw, ro string, err error)
	Keys(ctx context.Context, ref string) (anon, service string, public []jwtx.Key, err error)
	// ServiceToken signs a service_role token of ref with the project's current
	// service_role key, issued at iat and expiring at exp, for the member
	// (iss, sub) whose role is role. The role and the key are read together,
	// in one snapshot: ErrNotMember when the member's role there is not role.
	ServiceToken(ctx context.Context, ref, iss, sub, role string, iat, exp time.Time) (string, error)
	// Functions is ref's deployed functions, each at its newest version, and
	// the names of its functions' environment (never a value).
	Functions(ctx context.Context, ref string) ([]Function, []string, error)
	// MCPToken is ref's MCP token id, expired or not; ErrNotHere for none.
	MCPToken(ctx context.Context, ref, id string) (MCPToken, error)
}

// MCPToken is what the socket checks of an MCP endpoint's token on every call:
// its member, the role it was issued in, whether it is read-only, its expiry.
type MCPToken struct {
	Iss, Sub, Role string
	ReadOnly       bool
	ExpiresAt      time.Time
}

// ErrNotHere is what Projects.Facts returns for a project that is unknown, not
// placed on this node, or not live.
var ErrNotHere = errors.New("dashsock: project not placed on this node")

// DBPassword is the dashboard's reset of a project's database password.
type DBPassword interface {
	// SetDBPassword seals password as the pending secret of ref's postgres
	// login, records that the owner (iss, sub) set it from the dashboard, and
	// submits the re-key that adopts it: one transaction under the project's
	// row lock, the member's role read in it. Nothing written: ErrBusy when an
	// operation of another kind is open, PasswordBusy when a re-key is open or
	// one of the login is queued, ErrNotActive when the project is not
	// active; ErrPasswordInUse when another platform login has that password;
	// ErrNotMember when the member is not an owner there. ErrUnknownOutcome
	// when the commit was sent and not answered. A pending secret of a re-key
	// that failed is replaced. A commit made is answered as made, though ctx
	// ran out while it ran.
	SetDBPassword(ctx context.Context, ref, iss, sub, password string) (opID int64, err error)
}

// ErrBusy is what DBPassword.SetDBPassword returns when the project cannot
// take a password now: as it is, because an operation of another kind is
// open (PasswordBusy and ErrNotActive are the other causes).
var ErrBusy = errors.New("dashsock: the project is busy")

// ErrPasswordInUse is what DBPassword.SetDBPassword returns when the password
// is that of another of the project's platform logins.
var ErrPasswordInUse = errors.New("dashsock: the password is another login's")

// ErrNotMember is what Projects.ServiceToken returns when the member's role,
// read with the key, is not the one asked.
var ErrNotMember = errors.New("dashsock: not a member in this role")

const (
	socketFile     = "dash.sock"
	maxConns       = 64
	maxHeaderBytes = 8 << 10
	headerTimeout  = 2 * time.Second
	requestTimeout = 800 * time.Millisecond
	// The per-ref rate, 20 a second with a burst of 40, as a credit of time:
	// each request costs perRequest and the credit never exceeds burstCredit.
	perRequest  = time.Second / 20
	burstCredit = 40 * perRequest
	// Buckets are pruned of full ones above this many refs; refs come only
	// from verified assertions, so the map stays near the node's projects.
	maxBuckets = 4096
)

var b64 = base64.RawURLEncoding

// chown is os.Chown; a test that does not run as root replaces it.
var chown = os.Chown

// Server answers the dashboard socket's two requests. Log, when set before
// Serve, receives the resolutions and key releases; nil logs to slog.Default.
type Server struct {
	Log *slog.Logger
	// PoolerLabel, when set before Serve, is the node's pooler label: a
	// resolve then carries the project's pooled host, user and ports. Without
	// one the database password is not set from the dashboard.
	PoolerLabel string
	// DBPassword and Contained, when both set before Serve, serve POST
	// /v1/db-password; Contained reports whether the node's containment is
	// verified. Either nil answers that route 503.
	DBPassword DBPassword
	Contained  func() bool
	// AuthConfig, when set before Serve, serves /v1/auth-config (its PATCH
	// also needs Contained); nil answers that route 503.
	AuthConfig AuthConfigOps

	pub      ed25519.PublicKey
	node     string
	base     string
	addrs    dashcfg.Addrs
	members  Members
	projects Projects
	now      func() time.Time
	peerUID  func(net.Conn) (uint32, error)
	maxConns int

	mu      sync.Mutex
	buckets map[string]*bucket // per ref, every request
	mcp     map[string]*bucket // per ref, the MCP endpoint's calls: apart from the dashboard's
	tokens  map[string]*bucket // per ref and member, the tokens issued
	tests   map[string]*bucket // per ref and member, the tester's tokens issued
}

type bucket struct {
	credit time.Duration
	at     time.Time
}

// NewServer returns a server for the node's assertion key and id. a must be
// dashcfg.For's: a resolve that would carry a connection string rendered from
// a zero address is answered unavailable.
func NewServer(pub ed25519.PublicKey, node, baseDomain string, a dashcfg.Addrs, m Members, p Projects) *Server {
	return &Server{pub: pub, node: node, base: baseDomain, addrs: a, members: m, projects: p,
		now: time.Now, peerUID: socketPeerUID, maxConns: maxConns, buckets: map[string]*bucket{}, mcp: map[string]*bucket{}, tokens: map[string]*bucket{}, tests: map[string]*bucket{}}
}

// Listen creates SocketDir (root, group StudioUID, 0750), removes a stale socket
// at the socket's path (anything else there is an error, left alone), and
// listens there (root, group StudioUID, 0660).
func Listen(p dashcfg.Paths) (net.Listener, error) {
	dir := p.SocketDir()
	if err := os.MkdirAll(filepath.Dir(dir), 0o755); err != nil {
		return nil, fmt.Errorf("dashsock: %w", err)
	}
	if err := os.Mkdir(dir, 0o750); err != nil && !errors.Is(err, fs.ErrExist) {
		return nil, fmt.Errorf("dashsock: %w", err)
	}
	if fi, err := os.Lstat(dir); err != nil || !fi.IsDir() {
		return nil, fmt.Errorf("dashsock: %s is not a directory", dir)
	}
	if err := chown(dir, 0, dashcfg.StudioUID); err != nil {
		return nil, fmt.Errorf("dashsock: %w", err)
	}
	if err := os.Chmod(dir, 0o750); err != nil {
		return nil, fmt.Errorf("dashsock: %w", err)
	}
	sock := filepath.Join(dir, socketFile)
	if fi, err := os.Lstat(sock); err == nil {
		if fi.Mode().Type() != fs.ModeSocket {
			return nil, fmt.Errorf("dashsock: %s exists and is not a socket", sock)
		}
		if err := os.Remove(sock); err != nil {
			return nil, fmt.Errorf("dashsock: stale socket: %w", err)
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("dashsock: %w", err)
	}
	l, err := net.Listen("unix", sock)
	if err != nil {
		return nil, fmt.Errorf("dashsock: %w", err)
	}
	if err := chown(sock, 0, dashcfg.StudioUID); err != nil {
		l.Close()
		return nil, fmt.Errorf("dashsock: %w", err)
	}
	if err := os.Chmod(sock, 0o660); err != nil {
		l.Close()
		return nil, fmt.Errorf("dashsock: %w", err)
	}
	return l, nil
}

type peerKey struct{}

type peer struct {
	uid uint32
	ok  bool
}

// Serve answers on l until it is closed: at most 64 connections, the request
// header within 2 s and 8 KiB, the whole request read and its answer written
// within 2 s each, an idle connection closed after 2 s.
func (s *Server) Serve(l net.Listener) error {
	hs := &http.Server{
		Handler:           s,
		ReadHeaderTimeout: headerTimeout,
		IdleTimeout:       headerTimeout,
		// A body that never arrives, or an answer never read, frees its slot
		// within these; the 800 ms handler budget fits the write bound.
		ReadTimeout:  headerTimeout,
		WriteTimeout: headerTimeout,
		// The server reads up to MaxHeaderBytes + 4096 bytes of request line
		// and header; this makes that 8 KiB.
		MaxHeaderBytes: maxHeaderBytes - 4096,
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			if cc, ok := c.(*capConn); ok {
				c = cc.Conn
			}
			uid, err := s.peerUID(c)
			return context.WithValue(ctx, peerKey{}, peer{uid, err == nil})
		},
	}
	return hs.Serve(&capListener{Listener: l, sem: make(chan struct{}, s.maxConns), done: make(chan struct{})})
}

// socketPeerUID reads the uid of the process at the other end of a Unix socket.
func socketPeerUID(c net.Conn) (uint32, error) {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return 0, errors.New("dashsock: not a Unix socket")
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return 0, err
	}
	var u *syscall.Ucred
	var gerr error
	if err := raw.Control(func(fd uintptr) {
		u, gerr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil {
		return 0, err
	}
	if gerr != nil {
		return 0, gerr
	}
	return u.Uid, nil
}

func (s *Server) log() *slog.Logger {
	if s.Log != nil {
		return s.Log
	}
	return slog.Default()
}

func refuse(w http.ResponseWriter, status int, code string) {
	answer(w, status, struct {
		Code string `json:"code"`
	}{code})
}

func answer(w http.ResponseWriter, status int, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		status, b = http.StatusServiceUnavailable, []byte(`{"code":"unavailable"}`)
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	w.Write(b)
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if p, _ := r.Context().Value(peerKey{}).(peer); !p.ok || p.uid != dashcfg.StudioUID {
		refuse(w, http.StatusForbidden, "peer")
		return
	}
	switch r.RequestURI {
	case "/v1/resolve", "/v1/keys", "/v1/token", "/v1/functions", "/v1/db-password", "/v1/auth-config":
	default:
		refuse(w, http.StatusNotFound, "not_found")
		return
	}
	authPatch := r.RequestURI == "/v1/auth-config" && r.Method == http.MethodPatch
	if r.RequestURI == "/v1/auth-config" && r.Method != http.MethodGet && !authPatch ||
		r.RequestURI != "/v1/auth-config" && r.Method != http.MethodPost {
		refuse(w, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	// Two requests take a body, the password of at most MaxPasswordBody
	// bytes and the Auth settings' change of at most MaxAuthConfigBody; the
	// others none.
	body := r.RequestURI == "/v1/db-password" || authPatch
	if r.RequestURI == "/v1/db-password" && r.ContentLength > MaxPasswordBody {
		refuseWords(w, "body_too_large")
		return
	}
	if authPatch && r.ContentLength > MaxAuthConfigBody {
		refuseAuthWords(w, "body_too_large")
		return
	}
	if !body && r.ContentLength != 0 {
		refuse(w, http.StatusBadRequest, "bad_request")
		return
	}
	toks := r.Header.Values(HeaderAssertion)
	if len(toks) != 1 {
		refuse(w, http.StatusUnauthorized, "bad_assertion")
		return
	}
	a, err := dashtok.VerifyAssertion(s.pub, toks[0], s.node, s.now())
	if err != nil {
		refuse(w, http.StatusUnauthorized, "bad_assertion")
		return
	}
	// The MCP endpoint's purpose decides first: resolve and keys alone, in a
	// bucket of their own.
	tokID, tokRO, mcp := dashtok.MCPPurpose(a.Purpose)
	if mcp && r.RequestURI != "/v1/resolve" && r.RequestURI != "/v1/keys" {
		refuse(w, http.StatusNotFound, "no_mcp")
		return
	}
	if mcp && !s.take(s.mcp, a.Ref, perRequest, burstCredit) || !mcp && !s.allow(a.Ref) {
		refuse(w, http.StatusTooManyRequests, "rate_limited")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), requestTimeout)
	defer cancel()
	f, err := s.projects.Facts(ctx, a.Ref)
	if errors.Is(err, ErrNotHere) {
		refuse(w, http.StatusNotFound, "not_here")
		return
	}
	if err != nil {
		s.unavailable(w, a, "facts")
		return
	}
	switch f.State {
	case "active", "restarting", "restoring":
	default:
		refuse(w, http.StatusNotFound, "not_here")
		return
	}
	// An MCP call: both switches on, and its token still there, unexpired, of
	// this member in this role and kind, read now (whatever the gateway's file says).
	if mcp {
		if !f.MCP {
			refuse(w, http.StatusNotFound, "no_mcp")
			return
		}
		t, err := s.projects.MCPToken(ctx, a.Ref, tokID)
		if err != nil && !errors.Is(err, ErrNotHere) {
			s.unavailable(w, a, "mcp_token")
			return
		}
		if err != nil || t.Iss != a.Iss || t.Sub != a.Sub || t.Role != a.Role || t.ReadOnly != tokRO || !t.ExpiresAt.After(s.now()) {
			refuse(w, http.StatusNotFound, "no_mcp")
			return
		}
	}
	role, err := s.members.MemberRole(ctx, a.Ref, a.Iss, a.Sub)
	if err != nil && ctx.Err() != nil {
		s.unavailable(w, a, "member")
		return
	}
	// Any other error is no member: a refusal, never an outage Studio would
	// answer from its cache.
	if err != nil || role != a.Role {
		refuse(w, http.StatusForbidden, "not_a_member")
		return
	}
	switch r.RequestURI {
	case "/v1/resolve":
		s.resolve(ctx, w, a, f)
	case "/v1/keys":
		s.keys(ctx, w, a)
	case "/v1/functions":
		s.functions(ctx, w, a, f)
	case "/v1/db-password":
		s.dbPassword(ctx, w, r, a)
	case "/v1/auth-config":
		if authPatch {
			s.setAuthConfig(ctx, w, r, a)
		} else {
			s.authConfig(ctx, w, a)
		}
	default:
		s.token(ctx, w, a, f)
	}
}

// unavailable answers 503 and logs the step; never the error, whose text may
// come from a secret's source.
func (s *Server) unavailable(w http.ResponseWriter, a dashtok.Assertion, step string) {
	s.log().Warn("dashboard socket: unavailable", "ref", a.Ref, "step", step)
	refuse(w, http.StatusServiceUnavailable, "unavailable")
}

func (s *Server) resolve(ctx context.Context, w http.ResponseWriter, a dashtok.Assertion, f Facts) {
	rw, ro, err := s.projects.Passwords(ctx, a.Ref)
	if err != nil {
		s.unavailable(w, a, "passwords")
		return
	}
	ver, err := nodecfg.LockedPostgresVersion()
	if err != nil {
		s.unavailable(w, a, "version")
		return
	}
	ans := ResolveAnswer{
		Ref: a.Ref, Name: f.Name, State: f.State, DBVersion: ver, PgMeta: dashcfg.PgMetaIndex(f.SubnetIndex),
		APIURL: "https://" + a.Ref + "." + s.base,
		DataAPI: DataAPI{Schemas: strings.Split(pgconf.PostgRESTSchemas, ", "),
			ExtraSearchPath: strings.Split(pgconf.PostgRESTExtraSearchPath, ", ")},
		Generation: f.Generation, Services: f.Services, MCP: f.MCP, At: s.now().UTC().Format(time.RFC3339),
	}
	var ok bool
	if RoleClass(a.Role) == "rw" {
		if ans.DSNRW, ok = s.dsn(dashcfg.LoginRW, rw, f.SubnetIndex); !ok {
			s.unavailable(w, a, "dsn_rw")
			return
		}
	}
	if ro != "" {
		if ans.DSNRO, ok = s.dsn(dashcfg.LoginRO, ro, f.SubnetIndex); !ok {
			s.unavailable(w, a, "dsn_ro")
			return
		}
	}
	// Every member role, whatever the purpose: names and ports, nothing secret.
	if login := Login(a.Role); s.PoolerLabel != "" && login != "" {
		ans.PoolerHost = poolcfg.Host(s.base, s.PoolerLabel, a.Ref)
		ans.PoolerUser = login + "." + a.Ref
		ans.PoolerSessionPort, ans.PoolerTransactionPort = poolcfg.SessionPort, poolcfg.TxnPort
	}
	s.log().Info("dashboard resolve", "ref", a.Ref, "iss", a.Iss, "sub", a.Sub, "role", a.Role)
	answer(w, http.StatusOK, ans)
}

// dsn renders a connection string and holds it to the form Studio accepts.
func (s *Server) dsn(login, password string, subnet int) (string, bool) {
	d := dashcfg.DSN(s.addrs, login, password, subnet)
	_, _, err := dashcfg.ParseDSN(s.addrs, d)
	return d, err == nil
}

func (s *Server) keys(ctx context.Context, w http.ResponseWriter, a dashtok.Assertion) {
	anon, service, pub, err := s.projects.Keys(ctx, a.Ref)
	if err != nil {
		s.unavailable(w, a, "keys")
		return
	}
	ans := KeysAnswer{AnonKey: anon, SigningKeys: make([]SigningKey, 0, len(pub))}
	for _, k := range pub {
		if k.Pub == nil || k.Pub.N == nil {
			s.unavailable(w, a, "keys")
			return
		}
		ans.SigningKeys = append(ans.SigningKeys, SigningKey{Kid: k.KID, Class: string(k.Class), Alg: "RS256",
			Kty: "RSA", N: b64.EncodeToString(k.Pub.N.Bytes()), E: b64.EncodeToString(big.NewInt(int64(k.Pub.E)).Bytes())})
	}
	if (a.Role == dashcfg.RoleOwner || a.Role == dashcfg.RoleDeveloper) && a.Purpose == "reveal" {
		ans.ServiceRoleKey = service
		s.log().Info("dashboard service key released", "ref", a.Ref, "iss", a.Iss, "sub", a.Sub, "role", a.Role)
	}
	answer(w, http.StatusOK, ans)
}

// functions answers the project's functions and its environment's names to
// any member, while Functions is on.
func (s *Server) functions(ctx context.Context, w http.ResponseWriter, a dashtok.Assertion, f Facts) {
	if !f.Services.Functions {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusConflict)
		w.Write([]byte(`{"code":"no_service","message":"Functions is not enabled for this project."}`))
		return
	}
	fns, names, err := s.projects.Functions(ctx, a.Ref)
	if err != nil {
		s.unavailable(w, a, "functions")
		return
	}
	ans := FunctionsAnswer{Functions: []Function{}, SecretNames: []string{}}
	ans.Functions = append(ans.Functions, fns...)
	ans.SecretNames = append(ans.SecretNames, names...)
	answer(w, http.StatusOK, ans)
}

// allow takes one request from ref's bucket.
func (s *Server) allow(ref string) bool { return s.take(s.buckets, ref, perRequest, burstCredit) }

// take takes the cost per from key's bucket in m, whose credit never
// exceeds burst.
func (s *Server) take(m map[string]*bucket, key string, per, burst time.Duration) bool {
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	b := m[key]
	if b == nil {
		if len(m) >= maxBuckets {
			for k, o := range m {
				if o.credit+now.Sub(o.at) >= burst {
					delete(m, k)
				}
			}
		}
		b = &bucket{credit: burst, at: now}
		m[key] = b
	}
	if d := now.Sub(b.at); d > 0 {
		b.credit, b.at = min(burst, b.credit+d), now
	}
	if b.credit < per {
		return false
	}
	b.credit -= per
	return true
}

// capListener holds a unit of its semaphore for every open connection.
type capListener struct {
	net.Listener
	sem  chan struct{}
	done chan struct{}
	once sync.Once
}

func (l *capListener) Accept() (net.Conn, error) {
	select {
	case l.sem <- struct{}{}:
	case <-l.done:
		return nil, net.ErrClosed
	}
	c, err := l.Listener.Accept()
	if err != nil {
		<-l.sem
		return nil, err
	}
	return &capConn{Conn: c, release: sync.OnceFunc(func() { <-l.sem })}, nil
}

func (l *capListener) Close() error {
	l.once.Do(func() { close(l.done) })
	return l.Listener.Close()
}

type capConn struct {
	net.Conn
	release func()
}

func (c *capConn) Close() error {
	err := c.Conn.Close()
	c.release()
	return err
}
