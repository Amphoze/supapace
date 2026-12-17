package gateway

import (
	"cmp"
	"context"
	"errors"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/Amphoze/supapace/internal/jwtx"
	"github.com/Amphoze/supapace/internal/routes"
	"github.com/Amphoze/supapace/internal/svccfg"
)

// The functions class: /functions/v1/<slug>[/…] to /<slug>[/…] of the
// project's runtime. A function with verify_jwt on takes the key rule; with
// it off, no key and the request's own credentials pass. The runtime is the
// tenant's code and answers as a hostile server would: its response head is
// bounded by the transport, its body by fnMaxResponse, its time by the
// transport and the server; the sandbox headers are set whatever it sends.
// The runtime accepts a request only with the header secret, set here from
// the route's generation after any client copy is removed (stripped).
func init() {
	classes = append(classes, class{name: "fn", path: fnPrefix, prefix: true,
		auth: authFn, preflight: fnPreflight, member: hasFn, upgrade: upgradeFn, awakeFn: awakeFn, forward: forwardFn})
}

const (
	fnPrefix      = "/functions/v1/"
	fnMaxResponse = 64 << 20 // bytes of a function's response body
	fnHeader      = "X-Supapace-Fn"
)

var fnSlugRE = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]{0,63}$`)

// fnRoute is a project's functions member.
type fnRoute struct {
	asleep   bool
	up       string // the runtime, host:port
	envGen   int64
	inFlight int             // requests in flight, and sockets open, of the project's functions
	verify   map[string]bool // slug → verify_jwt
}

func newFnRoute(fr *routes.FunctionsRoute) *fnRoute {
	v := make(map[string]bool, len(fr.Fns))
	for slug, f := range fr.Fns {
		v[slug] = f.VerifyJWT
	}
	return &fnRoute{asleep: fr.State == "asleep", up: strings.TrimPrefix(fr.Addr, "http://"), envGen: fr.EnvGen,
		inFlight: fr.InFlight, verify: v}
}

// fnState is the gateway's part of the functions: the header secret's key,
// the requests in flight per ref and the runtimes' transport.
type fnState struct {
	mu        sync.Mutex
	key       []byte
	file      string // where the key is read while it is not set
	byRef     map[string]int
	dial      func(ctx context.Context, network, addr string) (net.Conn, error)
	once      sync.Once
	transport *http.Transport
}

// SetFunctionsKey gives the gateway the key of the functions' header secret
// (svccfg.FnHeader); without it every function request answers 503. Call it
// before serving.
func (g *Gateway) SetFunctionsKey(key []byte) error {
	if len(key) != 32 {
		return errors.New("gateway: the functions key is not 32 bytes")
	}
	g.fn.mu.Lock()
	defer g.fn.mu.Unlock()
	g.fn.key = append([]byte(nil), key...)
	return nil
}

// SetFunctionsKeyFile names the file of the functions' key: read at a
// function request while no key is set (the daemon writes it when a
// project first enables functions). Call it before serving.
func (g *Gateway) SetFunctionsKeyFile(path string) { g.fn.file = path }

// SetFunctionsDial replaces how the runtimes are dialled (a node test dials
// inside a runtime's network namespace). Call it before serving.
func (g *Gateway) SetFunctionsDial(dial func(ctx context.Context, network, addr string) (net.Conn, error)) {
	g.fn.dial = dial
}

// fnTransport reaches the runtimes: at most a project's in-flight cap of
// connections to one runtime, the response head bounded as every upstream's.
func (g *Gateway) fnTransport() *http.Transport {
	g.fn.once.Do(func() {
		g.fn.transport = newTransport(upstreamIdle)
		if d := g.fn.dial; d != nil {
			g.fn.transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
				c, err := d(ctx, network, addr)
				if err == nil {
					fixBuffers(c)
				}
				return c, err
			}
		}
	})
	return g.fn.transport
}

// header is the header secret of ref at generation gen; false without a key.
func (g *Gateway) fnHeaderOf(ref string, gen int64) (string, bool) {
	g.fn.mu.Lock()
	key, file := g.fn.key, g.fn.file
	g.fn.mu.Unlock()
	if key == nil && file != "" {
		if b, err := os.ReadFile(file); err == nil && g.SetFunctionsKey(b) == nil {
			key = b
		}
	}
	if key == nil {
		return "", false
	}
	return svccfg.FnHeader(key, ref, gen), true
}

func (g *Gateway) acquireFn(ref string, limit int) bool {
	g.fn.mu.Lock()
	defer g.fn.mu.Unlock()
	if g.fn.byRef[ref] >= limit {
		return false
	}
	if g.fn.byRef == nil {
		g.fn.byRef = map[string]int{}
	}
	g.fn.byRef[ref]++
	return true
}

func (g *Gateway) releaseFn(ref string) {
	g.fn.mu.Lock()
	defer g.fn.mu.Unlock()
	if g.fn.byRef[ref]--; g.fn.byRef[ref] <= 0 {
		delete(g.fn.byRef, ref)
	}
}

// fnPath splits an escaped path of the class into the function's slug and
// the rest ("" or from its "/"); ok is false for a slug of another form.
func fnPath(escaped string) (slug, rest string, ok bool) {
	tail := strings.TrimPrefix(escaped, fnPrefix)
	slug, rest, _ = strings.Cut(tail, "/")
	if rest != "" || strings.HasSuffix(tail, "/") {
		rest = "/" + rest
	}
	// cleanPath admits an escaped NUL and a doubly escaped segment: no function
	// path takes either.
	low := strings.ToLower(rest)
	return slug, rest, fnSlugRE.MatchString(slug) && !strings.Contains(low, "%00") && !strings.Contains(low, "%25")
}

func hasFn(p *project) bool { return p.functions != nil }

// authFn is no check for a function the route says verify_jwt off, and the
// key rule for every other request of the class (an unknown function
// included: whether it exists is told only past the key). Upstream's
// functions gateway reads the key from Authorization alone, so a request
// with no apikey (header or query) and one "Authorization: Bearer" takes
// that bearer as its apikey: an anon or service_role key of the project
// passes, any other is refused as the same apikey would be, and a user
// token alone (an issuer's or the Auth server's) is no_apikey (it still
// needs the project's key beside it).
func authFn(r *http.Request, queryKeys []string, p *project, now time.Time) (bearer, code, msg string) {
	if slug, _, ok := fnPath(r.URL.EscapedPath()); ok && p.functions != nil {
		if v, known := p.functions.verify[slug]; known && !v {
			return "", "", ""
		}
	}
	if az := headerValues(r.Header, "Authorization"); len(az) == 1 && len(queryKeys) == 0 && len(headerValues(r.Header, "apikey")) == 0 {
		if tok, ok := cutBearer(az[0]); ok {
			if k, err := p.verify(tok, now); err == nil && (k.Class == "issuer" || k.Class == jwtx.ClassAuth) {
				return "", "no_apikey", ""
			}
			queryKeys = []string{tok}
		}
	}
	return authenticate(r.Header, queryKeys, p, now)
}

// awakeFn answers 404 for a function the route does not list, before
// anything could start for it.
func awakeFn(g *Gateway, w http.ResponseWriter, r *http.Request, ref string, p *project) (*project, bool) {
	slug, _, ok := fnPath(r.URL.EscapedPath())
	if _, known := p.functions.verify[slug]; !ok || !known {
		fail(w, http.StatusNotFound, "not_found")
		return nil, false
	}
	if !p.functions.asleep {
		g.noteFn(ref)
		return p, true
	}
	np, ok := g.hold(w, r, "fn:"+ref, ref, func(ctx context.Context) error { return g.wake.c.WakeFn(ctx, ref) },
		func(np *project) bool {
			return np.functions != nil && !np.functions.asleep && !np.draining && !np.stopped
		})
	if !ok {
		return nil, false
	}
	if _, known := np.functions.verify[slug]; !known {
		fail(w, http.StatusNotFound, "not_found")
		return nil, false
	}
	g.noteFn(ref)
	return np, true
}

// fnIdleStop is how long a runtime serves nothing before it is reported
// idle: its workers' wall time and five minutes.
const fnIdleStop = 400*time.Second + 5*time.Minute

// noteFn notes a request of ref's functions, or the end of one of its sockets.
func (g *Gateway) noteFn(ref string) {
	k := &g.wake
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.fnLast == nil {
		k.fnLast = map[string]time.Time{}
	}
	k.fnLast[ref] = k.clock()
}

// idleFunctions, under g.mu and g.wake.mu, returns the refs whose runtime is
// active, has no request in flight and no socket open, and had none for
// fnIdleStop; it forgets the refs whose member is gone.
func (g *Gateway) idleFunctions(tb *table, now time.Time) []string {
	k := &g.wake
	if k.fnLast == nil {
		k.fnLast = map[string]time.Time{}
	}
	for ref := range k.fnLast {
		if p := tb.projects[ref]; p == nil || p.functions == nil {
			delete(k.fnLast, ref)
		}
	}
	active := map[string]bool{}
	var idle []string
	for ref, p := range tb.projects {
		if p.functions == nil || p.functions.asleep || p.draining || p.stopped {
			continue
		}
		active[ref] = true
		if !k.fnActive[ref] { // new, enabled or woken since the last report: quiet from now
			k.fnLast[ref] = now
			continue
		}
		g.fn.mu.Lock()
		busy := g.fn.byRef[ref]
		g.fn.mu.Unlock()
		if busy == 0 && g.socks.byRef[ref] == 0 && now.Sub(k.fnLast[ref]) >= cmp.Or(tb.fnIdle, fnIdleStop) {
			idle = append(idle, ref)
		}
	}
	k.fnActive = active
	return idle
}

// fnCredentials sets what a function sees of the request's credentials: for
// verify_jwt on, the accepted credential as its bearer and the client's
// apikey; for off, the client's own Authorization and apikey as sent.
func fnCredentials(h, client http.Header, verify bool, bearer string) {
	for _, k := range []string{"Authorization", "Apikey"} {
		if vs := client.Values(k); len(vs) > 0 {
			h[k] = vs
		}
	}
	if verify {
		h["Authorization"] = []string{"Bearer " + bearer}
	}
}

// forwardFn proxies a request to the project's runtime within the
// project's functions in-flight cap.
func forwardFn(g *Gateway, w http.ResponseWriter, r *http.Request, c *classReq) {
	fr := c.p.functions
	slug, rest, _ := fnPath(r.URL.EscapedPath())
	secret, ok := g.fnHeaderOf(c.ref, fr.envGen)
	if !ok {
		fail(w, http.StatusServiceUnavailable, "unavailable")
		return
	}
	if !g.acquireFn(c.ref, fr.inFlight) {
		fail(w, http.StatusTooManyRequests, "too_many_requests")
		return
	}
	defer g.releaseFn(c.ref)
	verify := fr.verify[slug]
	g.forward(w, r, c.ref, upstream{transport: g.fnTransport(), addr: fr.up, host: c.name, maxResp: fnMaxResponse,
		set: func(h http.Header, peer string) {
			fnCredentials(h, r.Header, verify, c.bearer)
			h.Set("X-Forwarded-Host", c.name)
			h.Set("X-Forwarded-Proto", "https")
			h.Set("X-Forwarded-For", peer)
			h[fnHeader] = []string{secret}
		}}, "/"+slug+rest, c.query)
}

// upgradeFn relays a function's WebSocket. The gateway's own refusals (the
// key, the rate, the socket caps) come before the runtime is dialled: a
// refusal by the runtime reaches the client as the gateway's 502 only. A
// socket ends at the latest with its worker's wall time, when the runtime
// closes it.
func upgradeFn(g *Gateway, w http.ResponseWriter, r *http.Request, c *classReq) {
	fr := c.p.functions
	slug, rest, _ := fnPath(r.URL.EscapedPath())
	secret, ok := g.fnHeaderOf(c.ref, fr.envGen)
	if !ok {
		fail(w, http.StatusServiceUnavailable, "unavailable")
		return
	}
	h := http.Header{}
	fnCredentials(h, r.Header, fr.verify[slug], c.bearer)
	h[fnHeader] = []string{secret}
	target := "http://" + fr.up + "/" + slug + rest
	if c.query != "" {
		target += "?" + c.query
	}
	if _, err := url.Parse(target); err != nil {
		fail(w, http.StatusNotFound, "not_found")
		return
	}
	defer g.noteFn(c.ref) // its last activity is the socket's end
	g.relay(w, r, target, socketLimits{ref: c.ref, host: c.name, sockets: fr.inFlight, bytesPerS: fnBytesPerS,
		header: h, transport: g.fnTransport(),
		keep: func(p *project) bool {
			_, listed := p.functions.verifyOf(slug)
			return listed && !p.functions.asleep
		}})
}

// fnBytesPerS is a function socket's byte rate, each way: as Realtime's.
const fnBytesPerS = 3000 << 10

func (f *fnRoute) verifyOf(slug string) (verify, listed bool) {
	if f == nil {
		return false, false
	}
	verify, listed = f.verify[slug]
	return verify, listed
}

// ProjectAPI is the handler of the functions network's listener: the
// project API as on the public listener, every source a public client, and
// no studio host.
func (g *Gateway) ProjectAPI() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, _, ok := g.dash.studioHost(r.Host); ok {
			fail(w, http.StatusNotFound, "not_found")
			return
		}
		g.ServeHTTP(w, r)
	})
}

// fnPreflight reports a browser's CORS preflight of a function path, which
// the gateway answers itself (serveProject, before the authenticator). A
// browser sends it without credentials, so it cannot take the key rule: it
// reaches and starts nothing and spends none of the project's request
// rate. Every well-formed name is answered alike, listed or not (a preflight
// tells no function's name), except a function the route says verify_jwt
// off, which answers its own.
func fnPreflight(r *http.Request, p *project) bool {
	if r.Method != http.MethodOptions || len(r.Header.Values("Access-Control-Request-Method")) != 1 || p.functions == nil {
		return false
	}
	slug, _, ok := fnPath(r.URL.EscapedPath())
	v, known := p.functions.verify[slug]
	return ok && (v || !known)
}

// answerPreflight allows any origin to send the client libraries' headers:
// a function's answers carry no ambient credential (the gateway sets no
// cookie), its caller's key is in a header.
func answerPreflight(w http.ResponseWriter) {
	h := w.Header()
	sandbox(h)
	h.Set("Access-Control-Allow-Origin", "*")
	h.Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
	h.Set("Access-Control-Allow-Headers", "authorization, x-client-info, apikey, content-type")
	h.Set("Access-Control-Max-Age", "600")
	w.WriteHeader(http.StatusNoContent)
}
