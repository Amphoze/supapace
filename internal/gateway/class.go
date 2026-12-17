package gateway

import (
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

// class is one row of the project API's table: the requests it matches and
// how the steps after the project's state treat them (serveProject). A
// request no row matches is REST's, served as it always was.
type class struct {
	name    string
	methods []string // nil: any method
	path    string   // the escaped path, matched exactly; with prefix, also every path below it
	prefix  bool

	// auth is the class's authenticator; nil is the key rule (authenticate).
	auth func(r *http.Request, queryKeys []string, p *project, now time.Time) (bearer, code, msg string)
	// preflight reports a request the gateway answers itself as a CORS
	// preflight, before the authenticator: it spends no key, no token of the
	// project's bucket and reaches nothing. nil: none.
	preflight func(r *http.Request, p *project) bool
	// member reports whether the project's entry carries the class's
	// service; false answers 404, as for a path that does not exist.
	member func(p *project) bool
	// upgrade serves the class's upgraded requests (WebSockets); nil: a
	// request with an Upgrade header is refused 400.
	upgrade func(g *Gateway, w http.ResponseWriter, r *http.Request, c *classReq)
	// awakeFn replaces the project's wake for the class; nil: g.awake.
	awakeFn func(g *Gateway, w http.ResponseWriter, r *http.Request, ref string, p *project) (*project, bool)
	// forward serves the class's other requests, in a slot of the project
	// and of the gateway; nil: such a request is refused 400.
	forward func(g *Gateway, w http.ResponseWriter, r *http.Request, c *classReq)
}

// classReq is a request of a class that passed every check before its handler.
type classReq struct {
	name, ref string   // the host without its port, and the project
	p         *project // the entry to serve from, awake
	query     string   // the raw query without its apikey parameters
	bearer    string   // the credential the authenticator accepted
}

// classes is the table, matched in order. Each service appends its rows
// from its own file.
var classes []class

// classify returns the row of a request, matched on its method and its path
// as sent. Only a clean path is matched (cleanPath): any other is left to
// REST, which answers 404 for what is not its own.
func classify(method, escapedPath string) (*class, bool) {
	if !cleanPath(escapedPath) {
		return nil, false
	}
	for i := range classes {
		c := &classes[i]
		if (escapedPath == c.path || c.prefix && strings.HasPrefix(escapedPath, c.path)) &&
			(c.methods == nil || slices.Contains(c.methods, method)) {
			return c, true
		}
	}
	return nil, false
}

// cleanPath reports whether an escaped path is absolute and has no empty
// segment, no dot segment and no segment that decodes to one or that holds
// an escaped slash or backslash.
func cleanPath(p string) bool {
	rest, ok := strings.CutPrefix(p, "/")
	if !ok {
		return false
	}
	for _, seg := range strings.Split(rest, "/") {
		s, err := url.PathUnescape(seg)
		if err != nil || s == "" || s == "." || s == ".." || strings.ContainsAny(s, `/\`) {
			return false
		}
	}
	return true
}

// serveProject serves a request for project ref, whose host name is name,
// once the host and the TLS name are checked: the project's state, the
// class, the upgrade, the authenticator, the rate bucket, the body cap, the
// service's member, the wake, the in-flight caps, the handler.
func (g *Gateway) serveProject(w http.ResponseWriter, r *http.Request, name, ref string, p *project) {
	switch {
	case p.draining:
		fail(w, http.StatusServiceUnavailable, "project_restarting")
		return
	case p.stopped:
		refuse(w, http.StatusServiceUnavailable, "project_stopped", "the project is stopped")
		return
	}
	c, ok := classify(r.Method, r.URL.EscapedPath())
	if !ok {
		g.serveREST(w, r, name, ref, p)
		return
	}
	upgrading := len(headerValues(r.Header, "Upgrade")) > 0
	if upgrading && c.upgrade == nil {
		fail(w, http.StatusBadRequest, "upgrade_not_supported")
		return
	}
	query, queryKeys, ok := splitQuery(r.URL.RawQuery)
	if !ok {
		fail(w, http.StatusBadRequest, "bad_request")
		return
	}
	if c.preflight != nil && c.preflight(r, p) {
		if c.name == "auth" {
			answerCORSPreflight(w, r)
		} else {
			answerPreflight(w)
		}
		return
	}
	var bearer, code, msg string
	if c.auth == nil {
		bearer, code, msg = authenticate(r.Header, queryKeys, p, time.Now())
	} else {
		bearer, code, msg = c.auth(r, queryKeys, p, time.Now())
	}
	if code != "" {
		refuse(w, http.StatusUnauthorized, code, msg)
		return
	}
	if !g.rates.allow(ref, p.rate, time.Now()) {
		fail(w, http.StatusTooManyRequests, "too_many_requests")
		return
	}
	if r.ContentLength > maxBody {
		fail(w, http.StatusRequestEntityTooLarge, "body_too_large")
		return
	}
	if !c.member(p) {
		fail(w, http.StatusNotFound, "not_found")
		return
	}
	wake := c.awakeFn
	if wake == nil {
		wake = (*Gateway).awake
	}
	if p, ok = wake(g, w, r, ref, p); !ok {
		return
	}
	cl := &classReq{name: name, ref: ref, p: p, query: query, bearer: bearer}
	if upgrading {
		c.upgrade(g, w, r, cl)
		return
	}
	if c.forward == nil {
		fail(w, http.StatusBadRequest, "bad_request")
		return
	}
	if !g.acquireProject(ref) {
		fail(w, http.StatusTooManyRequests, "too_many_requests")
		return
	}
	defer g.releaseProject(ref)
	select {
	case g.inflight <- struct{}{}:
		defer func() { <-g.inflight }()
	default:
		fail(w, http.StatusServiceUnavailable, "unavailable")
		return
	}
	c.forward(g, w, r, cl)
}
