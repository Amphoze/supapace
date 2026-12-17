package gateway

import (
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

// The Auth class: /auth/v1/<path> to /<path> of the project's Auth server.
// The server reads no apikey, so the key rule is the gateway's alone: every
// path takes it except the few a browser reaches with no credential (authOpen),
// and a path of the admin API (authAdmin) takes the project's service_role
// key only. The server limits its rates per the first X-Forwarded-For
// address: the gateway sets that header to the peer and drops every other
// header a client could name an address with (authSpoofable).
func init() {
	classes = append(classes, class{name: "auth", path: authPrefix, prefix: true,
		auth: authAuth, member: hasAuth, forward: forwardAuth,
		// Every project answers alike, Auth on or off, as REST's do.
		preflight: func(r *http.Request, _ *project) bool { return corsPreflight(r) }})
}

const authPrefix = "/auth/v1/"

// authOpen is what passes with no apikey, by the escaped path below the
// prefix exactly: the link of an email, a provider's return (form_post
// included), the start of a provider sign-in, the public keys and the
// discovery document, which the server serves with no credential.
var authOpen = map[string][]string{
	"/verify":                           {http.MethodGet},
	"/callback":                         {http.MethodGet, http.MethodPost},
	"/authorize":                        {http.MethodGet},
	"/.well-known/jwks.json":            {http.MethodGet},
	"/.well-known/openid-configuration": {http.MethodGet},
}

func hasAuth(p *project) bool { return p.auth != "" }

// authRest is the escaped path below the prefix, from its "/".
func authRest(escaped string) string { return "/" + strings.TrimPrefix(escaped, authPrefix) }

// authAdmin reports a path of the admin API: one with a segment that,
// unescaped and in any case, is "admin" or "invite". Wider than the
// server's own routes on purpose: no spelling of one is left to the anon key.
func authAdmin(rest string) bool {
	for _, seg := range strings.Split(rest, "/") {
		s, err := url.PathUnescape(seg)
		if err != nil {
			return true
		}
		if s = strings.ToLower(s); s == "admin" || s == "invite" {
			return true
		}
	}
	return false
}

// authAuth: an open path passes with nothing (no credential is forwarded);
// every other is the key rule, and an admin path also needs the forwarded
// credential to be the project's service_role key. For a project without
// Auth every path is the key rule, so it answers as an unknown path does.
func authAuth(r *http.Request, queryKeys []string, p *project, now time.Time) (bearer, code, msg string) {
	rest := authRest(r.URL.EscapedPath())
	if p.auth != "" && slices.Contains(authOpen[rest], r.Method) {
		return "", "", ""
	}
	bearer, code, msg = authenticate(r.Header, queryKeys, p, now)
	if code != "" || p.auth == "" || !authAdmin(rest) {
		return bearer, code, msg
	}
	if k, err := p.verify(bearer, now); err != nil || k.Class != "service_role" {
		return "", "invalid_token", "only the project's service_role key may reach this path"
	}
	return bearer, "", ""
}

// authSpoofable reports a header, beyond those stripped for every class,
// that a server or a library may read a client's address from, or that the
// Auth server reads as the audience to sign up, sign in and sign tokens for
// (X-JWT-AUD: a second account under the address of an existing one).
func authSpoofable(name string) bool {
	switch strings.ToLower(name) {
	case "client-ip", "x-client-ip", "x-cluster-client-ip", "cf-connecting-ip", "fastly-client-ip", "sb-forwarded-for",
		"x-original-forwarded-for", "x-originating-ip", "x-remote-ip", "x-remote-addr", "x-envoy-external-address", "x-jwt-aud":
		return true
	}
	return false
}

// forwardAuth sends the request to the project's Auth server with the
// accepted credential as its bearer (none on an open path) and the peer as
// the only forwarded address. The server's answers, its redirects included,
// pass as every upstream's do.
func forwardAuth(g *Gateway, w http.ResponseWriter, r *http.Request, c *classReq) {
	g.forward(w, r, c.ref, upstream{transport: g.svcTransport, addr: c.p.auth, host: c.name, cors: true,
		set: func(h http.Header, peer string) {
			for k := range h {
				if authSpoofable(k) {
					delete(h, k)
				}
			}
			if c.bearer != "" {
				h["Authorization"] = []string{"Bearer " + c.bearer}
			}
			h["X-Forwarded-For"] = []string{peer}
		}}, authRest(r.URL.EscapedPath()), c.query)
}
