// Package outside is a test-only helper of the pooler lab: the one channel
// from the suite, which runs inside the test node, to the client outside it.
// The client runs the helper; the suite sends it one typed probe at a time.
// It answers only the node's lab address with the lab's token, dials only the
// node's lab address, and runs no command. It is in no image.
package outside

import (
	"bytes"
	"context"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

const (
	// Port is where the helper answers probes; ArrivalsPort accepts any
	// source and records it.
	Port, ArrivalsPort = 7071, 7072
	// TokenHeader carries the lab's token.
	TokenHeader = "X-Outside-Token"

	bodyMax     = 64 << 10
	holdMax     = 256
	holdSecsMax = 120
	arrivalsMax = 256
	probeMax    = 30 * time.Second
	parallel    = 4
	namesMax    = 256
)

// Request is one probe. Target must be the node's lab address; Source is 1
// or 2, the client's first or second lab address.
type Request struct {
	Probe      string `json:"probe"` // connect, tls, hold, arrivals, reset, authlab, mail
	Target     string `json:"target,omitempty"`
	Port       int    `json:"port,omitempty"`
	Source     int    `json:"source,omitempty"`
	ServerName string `json:"server_name,omitempty"` // tls, hold login
	CA         string `json:"ca,omitempty"`          // PEM: tls, hold login
	Count      int    `json:"count,omitempty"`       // hold
	Seconds    int    `json:"seconds,omitempty"`     // hold
	Login      bool   `json:"login,omitempty"`       // hold: log in through the pooler
	User       string `json:"user,omitempty"`
	Password   string `json:"password,omitempty"`
	Database   string `json:"database,omitempty"`
	// authlab: the certificate (and key) of the lab's names, the mail
	// accounts (user: password) and the identity provider's client.
	Cert         string            `json:"cert,omitempty"`
	Key          string            `json:"key,omitempty"`
	Accounts     map[string]string `json:"accounts,omitempty"`
	ClientID     string            `json:"client_id,omitempty"`
	ClientSecret string            `json:"client_secret,omitempty"`
}

// Outcomes, the closed list.
const (
	Open, Refused, Timeout, Reset, TLS, Auth = "open", "refused", "timeout", "reset", "tls", "auth"
)

// Answer is what a probe found: an outcome of the closed list (or "sqlstate
// XXXXX"), the elapsed milliseconds and, by probe, how many stand, the
// certificate's names or the arrivals.
type Answer struct {
	OK       bool      `json:"ok"`
	MS       int64     `json:"ms"`
	Outcome  string    `json:"outcome,omitempty"`
	Count    int       `json:"count,omitempty"`
	Names    []string  `json:"names,omitempty"`
	Arrivals []Arrival `json:"arrivals,omitempty"`
	Mail     []Mail    `json:"mail,omitempty"`
	IdP      []IdPHit  `json:"idp,omitempty"`
	Error    string    `json:"error,omitempty"`
}

// Arrival is one connection to the arrivals port.
type Arrival struct {
	Source string    `json:"source"`
	At     time.Time `json:"at"`
}

// Server is the helper's state.
type Server struct {
	Node    netip.Addr    // the node's lab address: the one source answered, the one target dialled
	Sources [2]netip.Addr // the client's lab addresses
	Token   []byte

	slots chan struct{}
	mu    sync.Mutex
	held  []net.Conn
	pg    []*pgconn.PgConn
	stop  []*time.Timer
	seen  []Arrival
	lab   authLab
}

func (s *Server) init() {
	if s.slots == nil {
		s.slots = make(chan struct{}, parallel)
	}
}

// Handler answers probes from the node with the token; anything else is
// closed unanswered.
func (s *Server) Handler() http.Handler {
	s.init()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ap, err := netip.ParseAddrPort(r.RemoteAddr)
		if err != nil || ap.Addr().Unmap() != s.Node || r.Method != http.MethodPost ||
			subtle.ConstantTimeCompare([]byte(r.Header.Get(TokenHeader)), s.Token) != 1 || len(s.Token) == 0 {
			drop(w)
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, bodyMax+1))
		if err != nil || len(body) > bodyMax {
			reply(w, Answer{Error: "body over 64 KiB"})
			return
		}
		var q Request
		dec := json.NewDecoder(bytes.NewReader(body))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&q); err != nil || dec.More() {
			reply(w, Answer{Error: "not one request"})
			return
		}
		if err := s.check(q); err != nil {
			reply(w, Answer{Error: err.Error()})
			return
		}
		select {
		case s.slots <- struct{}{}:
		case <-r.Context().Done():
			return
		}
		defer func() { <-s.slots }()
		reply(w, s.run(r.Context(), q))
	})
}

// drop closes the connection without an answer.
func drop(w http.ResponseWriter) {
	if hj, ok := w.(http.Hijacker); ok {
		if c, _, err := hj.Hijack(); err == nil {
			c.Close()
			return
		}
	}
	w.WriteHeader(http.StatusForbidden)
}

func reply(w http.ResponseWriter, a Answer) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(a)
}

// check refuses, before anything is dialled, every request outside the
// closed set.
func (s *Server) check(q Request) error {
	switch q.Probe {
	case "reset", "arrivals", "authlab", "mail":
		return nil
	case "connect", "tls", "hold":
	default:
		return fmt.Errorf("unknown probe %.32q", q.Probe)
	}
	switch t, err := netip.ParseAddr(q.Target); {
	case err != nil || t != s.Node:
		return errors.New("the target is not the node's address")
	case q.Port < 1 || q.Port > 65535:
		return errors.New("a port outside 1 to 65535")
	case q.Source != 1 && q.Source != 2:
		return errors.New("the source is not one of the two")
	}
	if q.Probe == "hold" && (q.Count < 1 || q.Count > holdMax || q.Seconds < 1 || q.Seconds > holdSecsMax) {
		return fmt.Errorf("a count above %d or a time above %d s", holdMax, holdSecsMax)
	}
	return nil
}

func (s *Server) run(ctx context.Context, q Request) Answer {
	start := time.Now()
	a := Answer{OK: true}
	switch q.Probe {
	case "reset":
		s.reset()
	case "authlab":
		if err := s.startAuthLab(q); err != nil {
			return Answer{Error: err.Error()}
		}
	case "mail":
		a.Mail, a.IdP = s.lab.record()
	case "arrivals":
		s.mu.Lock()
		a.Arrivals = append([]Arrival(nil), s.seen...)
		s.mu.Unlock()
	case "connect":
		ctx, cancel := context.WithTimeout(ctx, probeMax)
		defer cancel()
		c, err := s.dial(ctx, q)
		a.Outcome = outcome(err)
		if c != nil {
			c.Close()
		}
	case "tls":
		ctx, cancel := context.WithTimeout(ctx, probeMax)
		defer cancel()
		a.Outcome, a.Names = s.tls(ctx, q)
	case "hold":
		a.Outcome, a.Count = s.hold(ctx, q)
	}
	a.MS = time.Since(start).Milliseconds()
	return a
}

func (s *Server) dialer(q Request) *net.Dialer {
	return &net.Dialer{LocalAddr: &net.TCPAddr{IP: s.Sources[q.Source-1].AsSlice()}}
}

func (s *Server) dial(ctx context.Context, q Request) (net.Conn, error) {
	return s.dialer(q).DialContext(ctx, "tcp4", netip.AddrPortFrom(s.Node, uint16(q.Port)).String())
}

// outcome names a dial's or a handshake's end by the closed list.
func outcome(err error) string {
	var ne net.Error
	switch {
	case err == nil:
		return Open
	case errors.Is(err, syscall.ECONNREFUSED):
		return Refused
	case errors.Is(err, syscall.ECONNRESET), errors.Is(err, io.EOF), errors.Is(err, syscall.EPIPE):
		return Reset
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &ne) && ne.Timeout():
		return Timeout
	}
	return Reset
}

func roots(pemText string) *x509.CertPool {
	p := x509.NewCertPool()
	p.AppendCertsFromPEM([]byte(pemText))
	return p
}

// tls opens the port, asks for TLS as a Postgres client does, and verifies
// the server's certificate against the request's CA for its server name.
func (s *Server) tls(ctx context.Context, q Request) (string, []string) {
	c, err := s.dial(ctx, q)
	if err != nil {
		return outcome(err), nil
	}
	defer c.Close()
	if d, ok := ctx.Deadline(); ok {
		c.SetDeadline(d)
	}
	// SSLRequest: length 8, code 80877103.
	if _, err := c.Write([]byte{0, 0, 0, 8, 4, 210, 22, 47}); err != nil {
		return outcome(err), nil
	}
	b := make([]byte, 1)
	if _, err := io.ReadFull(c, b); err != nil {
		return outcome(err), nil
	}
	if b[0] != 'S' {
		return TLS, nil
	}
	tc := tls.Client(c, &tls.Config{ServerName: q.ServerName, RootCAs: roots(q.CA), MinVersion: tls.VersionTLS12})
	if err := tc.HandshakeContext(ctx); err != nil {
		if errors.As(err, new(*tls.CertificateVerificationError)) || strings.Contains(err.Error(), "certificate") {
			return TLS, nil
		}
		return outcome(err), nil
	}
	var names []string
	if cs := tc.ConnectionState().PeerCertificates; len(cs) > 0 {
		names = clean(cs[0].DNSNames)
	}
	return Open, names
}

// clean keeps printable ASCII of the names, at most namesMax bytes in all.
func clean(in []string) []string {
	var out []string
	left := namesMax
	for _, n := range in {
		var b strings.Builder
		for _, r := range n {
			if r >= 0x21 && r < 0x7f && b.Len() < left {
				b.WriteRune(r)
			}
		}
		if b.Len() == 0 {
			continue
		}
		left -= b.Len()
		out = append(out, b.String())
		if left <= 0 {
			break
		}
	}
	return out
}

// hold opens up to Count connections and keeps them for Seconds, or until a
// reset: plain TCP, or logged in through the pooler with no statement. It
// answers how many stand, and the outcome of the first that did not.
func (s *Server) hold(ctx context.Context, q Request) (string, int) {
	until := time.Duration(q.Seconds) * time.Second
	first := ""
	n := 0
	// The connections are opened within the probe's bound; they stand longer.
	ctx, done := context.WithTimeout(ctx, probeMax)
	defer done()
	for range q.Count {
		dctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		var err error
		if q.Login {
			var pc *pgconn.PgConn
			pc, err = s.login(dctx, q)
			if err == nil {
				s.keep(nil, pc, until)
			}
		} else {
			var c net.Conn
			c, err = s.dial(dctx, q)
			if err == nil {
				s.keep(c, nil, until)
			}
		}
		cancel()
		if err != nil {
			if first == "" {
				first = loginOutcome(err)
			}
			continue
		}
		n++
	}
	if first == "" {
		first = Open
	}
	return first, n
}

func (s *Server) login(ctx context.Context, q Request) (*pgconn.PgConn, error) {
	cfg, err := pgconn.ParseConfig("sslmode=verify-full")
	if err != nil {
		return nil, err
	}
	cfg.Host, cfg.Port, cfg.User, cfg.Password, cfg.Database = s.Node.String(), uint16(q.Port), q.User, q.Password, q.Database
	cfg.TLSConfig = &tls.Config{ServerName: q.ServerName, RootCAs: roots(q.CA), MinVersion: tls.VersionTLS12}
	cfg.Fallbacks = nil
	cfg.DialFunc = s.dialer(q).DialContext
	cfg.RuntimeParams = map[string]string{}
	return pgconn.ConnectConfig(ctx, cfg)
}

func loginOutcome(err error) string {
	var pe *pgconn.PgError
	switch {
	case errors.As(err, &pe) && sqlstate(pe.Code):
		if pe.Code == "28P01" || pe.Code == "28000" {
			return Auth
		}
		return "sqlstate " + pe.Code
	case strings.Contains(err.Error(), "tls") || strings.Contains(err.Error(), "certificate"):
		return TLS
	}
	return outcome(err)
}

// sqlstate: five of 0-9 and A-Z. The far end chooses the code: in any other
// form it is not answered.
func sqlstate(code string) bool {
	return len(code) == 5 && strings.IndexFunc(code, func(r rune) bool { return (r < '0' || r > '9') && (r < 'A' || r > 'Z') }) < 0
}

func (s *Server) keep(c net.Conn, pc *pgconn.PgConn, until time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if c != nil {
		s.held = append(s.held, c)
		s.stop = append(s.stop, time.AfterFunc(until, func() { c.Close() }))
	}
	if pc != nil {
		s.pg = append(s.pg, pc)
		s.stop = append(s.stop, time.AfterFunc(until, func() { pc.Conn().Close() }))
	}
}

// reset closes everything held and empties the record.
func (s *Server) reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, t := range s.stop {
		t.Stop()
	}
	for _, c := range s.held {
		c.Close()
	}
	for _, pc := range s.pg {
		pc.Conn().Close()
	}
	s.held, s.pg, s.stop, s.seen = nil, nil, nil, nil
	s.lab.clear()
}

// Arrivals accepts any source on ln, answers one fixed line and records the
// source, at most arrivalsMax of them, until ln is closed.
func (s *Server) Arrivals(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		ap, _ := netip.ParseAddrPort(c.RemoteAddr().String())
		s.mu.Lock()
		if len(s.seen) < arrivalsMax {
			s.seen = append(s.seen, Arrival{Source: ap.Addr().Unmap().String(), At: time.Now().UTC()})
		}
		s.mu.Unlock()
		c.SetWriteDeadline(time.Now().Add(time.Second))
		io.WriteString(c, "outside\n")
		c.Close()
	}
}

// Ask sends one probe to the helper at addr and returns its answer.
func Ask(ctx context.Context, addr netip.Addr, token string, q Request) (Answer, error) {
	b, err := json.Marshal(q)
	if err != nil {
		return Answer{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, probeMax+5*time.Second)
	defer cancel()
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+net.JoinHostPort(addr.String(), strconv.Itoa(Port))+"/", bytes.NewReader(b))
	if err != nil {
		return Answer{}, err
	}
	r.Header.Set(TokenHeader, token)
	resp, err := http.DefaultClient.Do(r)
	if err != nil {
		return Answer{}, err
	}
	defer resp.Body.Close()
	var a Answer
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&a); err != nil {
		return Answer{}, err
	}
	if a.Error != "" {
		return a, errors.New("outside: " + a.Error)
	}
	return a, nil
}
