package gateway

import (
	"context"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Amphoze/supapace/internal/dashcfg"
	"github.com/Amphoze/supapace/internal/dashfile"
	"github.com/Amphoze/supapace/internal/dashtok"
	"github.com/Amphoze/supapace/internal/jwtx"
	"github.com/Amphoze/supapace/internal/nodecfg"
	"github.com/Amphoze/supapace/internal/routes"
	"github.com/Amphoze/supapace/internal/wakesock"
)

// dashCSP is the policy of every answer on a dashboard host.
const dashCSP = "frame-ancestors 'none'; base-uri 'self'; form-action 'self'; object-src 'none'"

// Dashboard is the gateway's dashboard class: the studio domain, its
// certificate, the key that signs sessions and assertions, the dashboard
// table, and the dashboard's in-flight slots and refusal counts.
type Dashboard struct {
	domain string
	cert   *tls.Certificate
	priv   ed25519.PrivateKey
	pub    ed25519.PublicKey
	broken error // a file that did not load: no studio class until a restart
	table  *DashTable

	slots chan struct{} // dashboard requests in flight, node-wide

	mu       sync.Mutex
	byRef    map[string]int                   // dashboard requests in flight per ref; no zero entries
	refused  map[string]*[5]int64             // refusals of rules 0 to 4 per ref ("_": the sign-in host) since the last log line
	signIns  map[string]*[nSignInCauses]int64 // the sign-in seam's answers per ref and cause, the same way
	projects int                              // GatewayDashProject
	ended    map[browserKey]*endedRec         // browser log-outs, a bounded cache of the daemon's records (dashended.go)

	logOut      logOutSink    // who records log-outs with the daemon (nil: nobody, every record stays pending)
	changer     memberChanger // who makes an admin's member change (nil: nobody, every change unavailable)
	changing    sync.Mutex    // held by the one member change in flight
	seen        seenReporter  // who records a sign-in's e-mail with the daemon (nil: nobody)
	seenSends   chan struct{} // sign-in reports in flight, node-wide
	logOutSends chan struct{} // log-out sends in flight, node-wide

	mcp mcpLimits // the MCP endpoint's own limits

	// The authorization-code flow: who redeems a code (nil: nobody, and the
	// flow answers unavailable), the key of the PKCE verifiers, the
	// redemptions in flight, and the codes already sent (under mu).
	exchange  codeExchanger
	pkce      [sha256.Size]byte
	exchanges chan struct{}
	exchanged rates                       // the redemptions' shared bucket (exchangeRate, key "") and one a source (exchangeSourceRate)
	usedCodes map[[sha256.Size]byte]int64 // a code's digest → when it was sent, unix seconds
	usedOrder [][sha256.Size]byte         // the same digests, oldest first
}

// codeExchanger redeems an authorization code with its PKCE verifier for an
// ID token (wakesock.Client: the daemon makes the call).
type codeExchanger interface {
	Exchange(ctx context.Context, code, verifier string) (idToken string, err error)
}

// Bounds of the code flow at the gateway.
const (
	// maxExchanges is the redemptions in flight: the daemon's own bound, so
	// that it never has to refuse one for want of a slot. One more waits for
	// its turn, exchangeWait at most, and is then answered unavailable:
	// several people signing in at one moment, or one browser's tabs, queue.
	maxExchanges  = 4
	maxSeenSends  = 4                // sign-in reports in flight: the wake socket's connections are few, and wakes must not wait behind reports
	maxUsedCodes  = 4096             // digests kept of the codes sent
	usedCodeSecs  = 2 * loginSeconds // for this long; an attempt lives loginSeconds
	exchangeBound = 8 * time.Second  // one redemption, the daemon's call included
)

// exchangeRate paces the redemptions of the whole gateway: whatever is sent
// to the sign-in endpoints, the issuer's token endpoint is asked at most this
// often from this node. A node's sign-ins are a handful a minute.
var exchangeRate = &routes.Rate{RPS: 5, Burst: 20}

// exchangeWait is how long a redemption waits for a place in flight; a
// variable only so that a test can shorten it.
var exchangeWait = 2 * time.Second

// exchangeSourceRate paces the redemptions of one source (an IPv4 address,
// an IPv6 /64) before the shared bucket is asked: the session endpoint is
// open to anyone, and a made-up cookie with a state that names it is enough
// to reach redeem, so without it one address could spend the whole of
// exchangeRate and keep every member's sign-in at the 503. Its burst is half
// the shared one: one source alone never empties the shared bucket.
// ponytail: fair between sources only; a flood from many addresses still
// spends exchangeRate (it cannot be told from many members signing in).
var exchangeSourceRate = &routes.Rate{RPS: 1, Burst: 10}

// SetCodeExchange gives d what redeems the authorization codes of an issuer
// of the code flow; call before serving.
func (d *Dashboard) SetCodeExchange(x codeExchanger) {
	if d != nil {
		d.exchange = x
	}
}

// seenReporter reports a dashboard sign-in and its e-mail to the daemon
// (wakesock.Client).
type seenReporter interface {
	Seen(ctx context.Context, s wakesock.Seen) error
}

// SetSeen gives d what reports each sign-in that carries an e-mail; call
// before serving. nil: none is reported.
func (d *Dashboard) SetSeen(x seenReporter) {
	if d != nil {
		d.seen = x
	}
}

// seenWait bounds the report of one sign-in (wakesock.SeenWait); a variable
// only so that a test can shorten it.
var seenWait = wakesock.SeenWait

// reportSeen tells the daemon of a sign-in, best effort: it waits seenWait at
// most, and a failure is counted under ref, never shown to the person. With
// maxSeenSends reports in flight it sends none and counts the skip: the
// person's invitations then wait for their next sign-in.
func (d *Dashboard) reportSeen(ctx context.Context, ref string, v wakesock.Seen) {
	if d.seen == nil {
		return
	}
	select {
	case d.seenSends <- struct{}{}:
		defer func() { <-d.seenSends }()
	default:
		d.countSignIn(ref, causeSeenSkipped)
		return
	}
	ctx, cancel := context.WithTimeout(ctx, seenWait)
	defer cancel()
	if err := d.seen.Seen(ctx, v); err != nil {
		d.countSignIn(ref, causeSeenUnavailable)
	}
}

// verifier is the PKCE verifier of the attempt (a, secret): 43 base64url
// characters, the HMAC-SHA256 of both under a key derived from the gateway's
// assertion key. It is computed again at redemption and stored nowhere.
func (d *Dashboard) verifier(a, secret string) string {
	m := hmac.New(sha256.New, d.pkce[:])
	m.Write([]byte(a + "." + secret))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

// taken reports whether code was presented for redemption within
// usedCodeSecs, recording nothing.
func (d *Dashboard) taken(code string, now time.Time) bool {
	sum := sha256.Sum256([]byte(code))
	d.mu.Lock()
	defer d.mu.Unlock()
	t, ok := d.usedCodes[sum]
	return ok && now.Unix()-t <= usedCodeSecs
}

// firstUse records code as sent and reports whether it was not before. The
// digests of the last maxUsedCodes codes are kept for usedCodeSecs; the
// oldest go first, so a flood of codes costs a bounded memory and can at
// most make the gateway forget a code the issuer itself still refuses.
func (d *Dashboard) firstUse(code string, now time.Time) bool {
	sum := sha256.Sum256([]byte(code))
	t := now.Unix()
	d.mu.Lock()
	defer d.mu.Unlock()
	forget := func() {
		delete(d.usedCodes, d.usedOrder[0])
		d.usedOrder = d.usedOrder[1:]
	}
	for len(d.usedOrder) > 0 && t-d.usedCodes[d.usedOrder[0]] > usedCodeSecs {
		forget()
	}
	if _, used := d.usedCodes[sum]; used {
		return false
	}
	if len(d.usedOrder) >= maxUsedCodes {
		forget()
	}
	d.usedCodes[sum] = t
	d.usedOrder = append(d.usedOrder, sum)
	return true
}

// dashRequest is what the sign-in and forwarding handlers get of a request
// the rules have classified.
type dashRequest struct {
	Table   *dashfile.File  // the table this request was classified against
	Ref     string          // the host's ref; "_" on the sign-in host
	Path    []string        // the segments rule 0 accepted, percent-decoded, case as sent
	Lower   []string        // the same, ASCII lower-cased
	Session dashtok.Session // zero on the paths that need none
	Role    string
	Purpose string
	Keys    []jwtx.Key // Table's issuer keys as dashboard keys
	Dash    *Dashboard // the domain, the signing key, the slots
	// Unpresented: rule 5's exception — a navigation without a session that
	// comes from this host's session page; a session cookie was set and did
	// not come back.
	Unpresented bool
	release     func() // the MCP endpoint: the project's place in flight
	Token       string // the MCP endpoint: the admitted token's id (never the token)
}

// The sign-in handler (rule 1, the sign-in host, rule 5's exception) and the
// forwarder (rule 11).
// While one is nil a request that reaches it is answered 503 unavailable.
var (
	dashAuth    func(http.ResponseWriter, *http.Request, *dashRequest)
	dashForward func(http.ResponseWriter, *http.Request, *dashRequest)
)

// LoadDashboard reads the dashboard's files under the gateway directory dir.
// Without dash/domain it returns nil: the gateway has no studio class. A
// domain, studio pair or assertion key that does not load is logged and
// returns a Dashboard that serves nothing; it never stops the gateway.
func LoadDashboard(dir string) *Dashboard {
	b, err := os.ReadFile(filepath.Join(dir, "dash", "domain"))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	l := dashcfg.Limits
	d := &Dashboard{slots: make(chan struct{}, l.GatewayDashNode), byRef: map[string]int{},
		refused: map[string]*[5]int64{}, signIns: map[string]*[nSignInCauses]int64{}, projects: l.GatewayDashProject,
		exchanges: make(chan struct{}, maxExchanges), logOutSends: make(chan struct{}, maxLogOutSends), seenSends: make(chan struct{}, maxSeenSends), usedCodes: map[[sha256.Size]byte]int64{}}
	if d.broken = d.load(dir, b, err); d.broken != nil {
		log.Printf("gateway: dashboard unavailable until restarted, project API served: %v", d.broken)
		return d
	}
	d.table = &DashTable{path: filepath.Join(dir, "dashboard.json"), domain: d.domain}
	return d
}

func (d *Dashboard) load(dir string, domain []byte, err error) error {
	if err != nil {
		return err
	}
	d.domain = strings.TrimSuffix(string(domain), "\n")
	if !nodecfg.ValidDomain(d.domain) {
		return fmt.Errorf("%s: not a domain name", filepath.Join(dir, "dash", "domain"))
	}
	certFile, keyFile := filepath.Join(dir, "tls-studio", "cert.pem"), filepath.Join(dir, "tls-studio", "key.pem")
	c, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return fmt.Errorf("%s, %s: %w", certFile, keyFile, err)
	}
	leaf, err := x509.ParseCertificate(c.Certificate[0])
	if err != nil {
		return fmt.Errorf("%s: %w", certFile, err)
	}
	if !slices.Contains(leaf.DNSNames, d.domain) || !slices.Contains(leaf.DNSNames, "*."+d.domain) {
		return fmt.Errorf("%s: does not name %s and *.%s", certFile, d.domain, d.domain)
	}
	d.cert = &c
	keyPath := filepath.Join(dir, "dash", "assert.key")
	kb, err := os.ReadFile(keyPath)
	if err == nil {
		d.priv, err = dashtok.ParsePrivate(kb)
	}
	if err != nil {
		return fmt.Errorf("%s: %w", keyPath, err)
	}
	d.pub = d.priv.Public().(ed25519.PublicKey)
	// The PKCE key: of the assertion key and of nothing a browser is given.
	k, err := hkdf.Key(sha256.New, d.priv.Seed(), nil, "supapace dashboard pkce v1", sha256.Size)
	if err != nil {
		return fmt.Errorf("%s: the PKCE key: %w", keyPath, err)
	}
	d.pkce = [sha256.Size]byte(k)
	return nil
}

// usable reports whether d serves the studio class.
func (d *Dashboard) usable() bool { return d != nil && d.broken == nil }

// health is the value of the X-Supapace-Dashboard header on /-/health.
func (d *Dashboard) health() string {
	if d.usable() {
		return "ok"
	}
	return "unavailable"
}

// SetDashboard gives g its dashboard class; call before serving.
func (g *Gateway) SetDashboard(d *Dashboard) { g.dash = d }

// Certificate is a tls.Config GetCertificate: the studio pair for the studio
// domain and every name under it; nil otherwise, so the server falls back to
// its first certificate.
func (g *Gateway) Certificate(hi *tls.ClientHelloInfo) (*tls.Certificate, error) {
	d := g.dash
	if !d.usable() {
		return nil, nil
	}
	if n := strings.ToLower(hi.ServerName); n == d.domain || strings.HasSuffix(n, "."+d.domain) {
		return d.cert, nil
	}
	return nil, nil
}

// Reload re-reads the dashboard table (see DashTable.Reload).
func (d *Dashboard) Reload() error {
	if !d.usable() {
		return nil
	}
	return d.table.Reload()
}

// Watch reloads the table every interval and logs the counted refusals once a
// minute, until ctx ends. A table error is logged when it changes.
func (d *Dashboard) Watch(ctx context.Context, every time.Duration) {
	if !d.usable() {
		return
	}
	go d.resendLogOuts(ctx)
	tick, minute := time.NewTicker(every), time.NewTicker(time.Minute)
	defer tick.Stop()
	defer minute.Stop()
	last := ""
	for {
		select {
		case <-ctx.Done():
			return
		case <-minute.C:
			d.logRefusals()
			continue
		case <-tick.C:
		}
		msg := ""
		if err := d.table.Reload(); err != nil {
			msg = err.Error()
		}
		if msg != last && msg != "" {
			log.Printf("gateway: dashboard file ignored, last good table kept: %s", msg)
		}
		last = msg
	}
}

// count records a refusal of rule n (0 to 4) for ref.
func (d *Dashboard) count(ref string, n int) {
	d.mu.Lock()
	defer d.mu.Unlock()
	c := d.refused[ref]
	if c == nil {
		c = new([5]int64)
		d.refused[ref] = c
	}
	c[n]++
}

// signInCause is why the sign-in seam answered as it did, for the answers
// that are counted. The causes are a fixed list: nothing of a request names
// one.
type signInCause int

const (
	causeOK                  signInCause = iota // a session cookie set
	causeState                                  // a state that does not parse, or names another or no host
	causeBinding                                // the attempt's cookie absent, doubled or no secret; the nonce
	causeTokenKey                               // no or an unknown or doubled key id, another algorithm, a key of another class
	causeTokenSignature                         // the signature
	causeTokenClaim                             // iss, aud, azp or sub
	causeTokenTime                              // expired, too old, not yet valid
	causeTokenForm                              // a field or body the posts refuse; a token that does not parse
	causeIssuerError                            // the callback's error field present, its value never read
	causeTicket                                 // a log-out query or ticket refused
	causeCrossOrigin                            // the same-origin rule's 403
	causeNotPresented                           // a session cookie set and not sent back
	causeTokenAuthTime                          // after a log-out, a token without auth_time or with one before the log-out
	causeExchangeRefused                        // the code flow: the token endpoint gave no ID token for the code
	causeExchangeUnavailable                    // the code flow: no answer from the daemon or the token endpoint; too many at once
	causeCodeReplayed                           // the code flow: a code presented a second time, not sent again
	causeLogOut                                 // a log-out recorded and acknowledged by the daemon
	causeLogOutPending                          // a log-out recorded, not acknowledged when answered
	causeLogOutFolded                           // a log-out folded into its principal's every-browser record
	causeLogOutFull                             // a log-out the daemon or the memory had no room for
	causeAdminToken                             // an access form whose token is not its session's
	causeAdminNotAdmin                          // an access form of a session that is not an admin's
	causeAdminChange                            // an admin's member change, whatever its outcome
	causeSeenUnavailable                        // a sign-in with an e-mail the daemon did not record in time
	causeSeenSkipped                            // a sign-in with an e-mail not reported: maxSeenSends in flight
	nSignInCauses
)

var signInCauseNames = [nSignInCauses]string{"ok", "state", "binding", "token_key", "token_signature", "token_claim",
	"token_time", "token_form", "issuer_error", "ticket", "cross_origin", "not_presented", "token_auth_time",
	"exchange_refused", "exchange_unavailable", "code_replayed",
	"log_out", "log_out_pending", "log_out_folded", "log_out_full", "admin_token", "admin_not_admin", "admin_change", "seen_unavailable", "seen_skipped"}

// countSignIn records an answer of the sign-in seam for ref by its cause.
func (d *Dashboard) countSignIn(ref string, c signInCause) {
	d.mu.Lock()
	defer d.mu.Unlock()
	n := d.signIns[ref]
	if n == nil {
		n = new([nSignInCauses]int64)
		d.signIns[ref] = n
	}
	n[c]++
}

// logRefusals writes one line per ref with its counts of refusals of rules 0
// to 4 since the last call, and one per ref with its sign-in answers by
// cause, and resets them. Neither is logged per request, so a flood of
// refused requests cannot fill the log. A ref with no counts writes no line.
func (d *Dashboard) logRefusals() {
	d.mu.Lock()
	counts, signIns := d.refused, d.signIns
	d.refused, d.signIns = map[string]*[5]int64{}, map[string]*[nSignInCauses]int64{}
	d.mu.Unlock()
	for _, ref := range slices.Sorted(maps.Keys(counts)) {
		c := counts[ref]
		log.Printf("gateway: dashboard refusals in the last minute: ref %s: rule0 %d rule2 %d rule3 %d rule4 %d", ref, c[0], c[2], c[3], c[4])
	}
	for _, ref := range slices.Sorted(maps.Keys(signIns)) {
		var b strings.Builder
		for i, n := range signIns[ref] {
			fmt.Fprintf(&b, " %s %d", signInCauseNames[i], n)
		}
		log.Printf("gateway: dashboard sign-in in the last minute: ref %s:%s", ref, b.String())
	}
}

// acquire takes one of ref's dashboard slots.
func (d *Dashboard) acquire(ref string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.byRef[ref] >= d.projects {
		return false
	}
	d.byRef[ref]++
	return true
}

func (d *Dashboard) release(ref string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.byRef[ref]--; d.byRef[ref] <= 0 {
		delete(d.byRef, ref)
	}
}

// studioHost classifies a Host value against the studio domain: the studio
// domain itself (label "", redirect only), the sign-in host (label
// dashcfg.SignInLabel) or a dashboard host (any other label one level under
// it). name is the host without its port; ok is false for any other host.
func (d *Dashboard) studioHost(host string) (name, label string, ok bool) {
	if !d.usable() {
		return "", "", false
	}
	if i := strings.IndexByte(host, ':'); i >= 0 {
		port := host[i+1:]
		if port == "" || strings.Trim(port, "0123456789") != "" {
			return "", "", false
		}
		host = host[:i]
	}
	if host == d.domain {
		return host, "", true
	}
	label, ok = strings.CutSuffix(host, "."+d.domain)
	if !ok || label == "" || strings.IndexByte(label, '.') >= 0 {
		return "", "", false
	}
	return host, label, true
}

// dashHeaders sets the headers every answer on a studio host carries,
// replacing any value: no sniffing, no framing, the page's own origin for
// bases, forms, openers, resources and referrers; HTTPS only. Never the
// sandbox.
func dashHeaders(h http.Header) {
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Security-Policy", dashCSP)
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	h.Set("Referrer-Policy", "same-origin")
	h.Set("Strict-Transport-Security", "max-age=31536000") // each host for itself: never includeSubDomains
}

// refusalHeaders are the headers of a refusal on a studio host.
func refusalHeaders(h http.Header, status int) {
	h.Set("Cache-Control", "no-store")
	dashHeaders(h)
	switch status {
	case http.StatusServiceUnavailable:
		h.Set("Retry-After", "5")
	case http.StatusTooManyRequests:
		h.Set("Retry-After", "1")
	}
}

// writeDash writes a refusal on a studio host: the gateway's error body with
// the dashboard's headers and no-store.
func writeDash(w http.ResponseWriter, status int, code string) {
	h := w.Header()
	h.Set("Content-Type", "application/json")
	refusalHeaders(h, status)
	w.WriteHeader(status)
	fmt.Fprintf(w, `{"code":%q}`, code)
}

// serveDash answers a request on a studio host: the studio domain's fixed
// answer; else the host's class, rule 0, then the sign-in handler (the
// sign-in host, rule 1) or the request rules and the forwarder.
func (g *Gateway) serveDash(w http.ResponseWriter, r *http.Request, name, label string) {
	d := g.dash
	if label == dashcfg.SignInLabel {
		w.Header().Set("Origin-Agent-Cluster", "?1") // every answer of the sign-in host, the refusals below too
	}
	if !d.inZone(r) {
		d.refuse(w, r, http.StatusMisdirectedRequest, "misdirected", false)
		return
	}
	if label == "" {
		d.serveStudioDomain(w, r)
		return
	}
	dt := d.table.cur.Load()
	if dt == nil {
		d.refuse(w, r, http.StatusServiceUnavailable, "unavailable", false)
		return
	}
	ref := label
	if label == dashcfg.SignInLabel {
		ref = "_"
	} else if _, ok := dt.file.Projects[label]; !ok {
		d.refuse(w, r, http.StatusNotFound, "not_found", false)
		return
	}
	raw, _, _ := strings.Cut(r.RequestURI, "?")
	path, ok := readPath(r.RequestURI)
	if !ok {
		d.count(ref, 0)
		d.refuse(w, r, http.StatusBadRequest, "bad_request", true)
		return
	}
	dr := &dashRequest{Table: &dt.file, Ref: ref, Path: path, Lower: lower(path), Keys: dt.keys, Dash: d}
	if ref == "_" || strings.HasPrefix(raw, "/-/auth/") {
		call(dashAuth, w, r, dr)
		return
	}
	if !d.rules(w, r, dt, dr, raw) {
		return
	}
	if dr.mcpPurpose() {
		defer dr.release()
	}
	if doorEntry(r, raw) {
		g.serveDoor(w, r, dr)
		return
	}
	release, ok := g.dashSlots(w, r, dr)
	if !ok {
		return
	}
	defer release()
	call(dashForward, w, r, dr)
}

// serveStudioDomain is the studio domain's one answer: a GET or HEAD of
// exactly "/" (any query) is 302 to the sign-in host; anything else is 404.
// It needs no table, applies no path rule, reads and sets no cookie, and
// nothing of the request reaches the answer.
func (d *Dashboard) serveStudioDomain(w http.ResponseWriter, r *http.Request) {
	raw, _, _ := strings.Cut(r.RequestURI, "?")
	if raw != "/" || r.Method != http.MethodGet && r.Method != http.MethodHead {
		d.refuse(w, r, http.StatusNotFound, "not_found", false)
		return
	}
	h := w.Header()
	h.Set("Location", "https://"+dashcfg.SignInLabel+"."+d.domain+"/")
	h.Set("Cache-Control", "no-store")
	dashHeaders(h)
	w.WriteHeader(http.StatusFound)
}

func call(h func(http.ResponseWriter, *http.Request, *dashRequest), w http.ResponseWriter, r *http.Request, dr *dashRequest) {
	if h == nil {
		writeDash(w, http.StatusServiceUnavailable, "unavailable")
		return
	}
	h(w, r, dr)
}

// dashSlots takes, in this order, a slot of the project, of the dashboard and
// of the gateway; a refusal is answered and logged here.
func (g *Gateway) dashSlots(w http.ResponseWriter, r *http.Request, dr *dashRequest) (release func(), ok bool) {
	d, ref := g.dash, dr.Ref
	if !d.acquire(ref) {
		accessLine(r, dr, http.StatusTooManyRequests, 0)
		d.refuse(w, r, http.StatusTooManyRequests, "too_many_requests", true)
		return nil, false
	}
	select {
	case d.slots <- struct{}{}:
	default:
		d.release(ref)
		accessLine(r, dr, http.StatusServiceUnavailable, 0)
		d.refuse(w, r, http.StatusServiceUnavailable, "unavailable", true)
		return nil, false
	}
	select {
	case g.inflight <- struct{}{}:
	default:
		<-d.slots
		d.release(ref)
		accessLine(r, dr, http.StatusServiceUnavailable, 0)
		d.refuse(w, r, http.StatusServiceUnavailable, "unavailable", true)
		return nil, false
	}
	return func() { <-g.inflight; <-d.slots; d.release(ref) }, true
}

// inZone reports whether a request to a studio host came on a connection
// whose TLS server name is a host of the studio domain too: the studio domain
// itself or one label under it, the names the one studio certificate covers.
// A browser reuses one HTTP/2 connection for every such host (connection
// coalescing), so a project host, the sign-in host and the studio domain are
// one zone for this check; everything after it — class, session, cookies,
// membership, limits — keys on the request's Host alone. No server name (a
// client that sent none got the first certificate) is judged by Host as
// before. Any other server name is answered 421.
func (d *Dashboard) inZone(r *http.Request) bool {
	if r.TLS == nil || r.TLS.ServerName == "" {
		return true
	}
	n := strings.ToLower(r.TLS.ServerName)
	if n == d.domain {
		return true
	}
	label, ok := strings.CutSuffix(n, "."+d.domain)
	return ok && label != "" && !strings.Contains(label, ".")
}
