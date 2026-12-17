package gateway

import (
	"net/http"
	"strings"
)

// CORS of the project API, for a browser app on any origin, as the client
// libraries expect it: REST's and Auth's preflights are the gateway's (no
// key, no upstream), and every answer of a project host carries
// Access-Control-Allow-Origin: * once, never with credentials. The gateway's
// own answers carry it from the start (corsOwn); an upstream's answer
// replaces them: REST's and Auth's are given the gateway's headers over the
// upstream's, a function's keep its own (forward). Studio hosts and the
// platform's own path never get any.

// corsExpose is what a browser app may read of an answer: PostgREST's own
// list, and what the client libraries read (the Auth admin API's paging,
// the refusals' headers, the API version).
const corsExpose = "content-encoding, content-location, content-range, content-type, date, location, range-unit, " +
	"link, x-total-count, x-supabase-api-version, www-authenticate, retry-after"

// corsDefaultHeaders is what a preflight allows when the request names no
// well-formed list: the client libraries' headers.
const corsDefaultHeaders = "authorization, x-client-info, apikey, content-type, accept-profile, content-profile, " +
	"prefer, range, x-supabase-api-version"

// The bounds of a requested header list the preflight echoes.
const (
	corsMaxList  = 1 << 10
	corsMaxNames = 64
)

// corsOwn sets the headers of the gateway's own answers on a project host.
func corsOwn(h http.Header) {
	h.Set("Access-Control-Allow-Origin", "*")
	h.Set("Access-Control-Expose-Headers", corsExpose)
}

// corsUpstream settles the CORS headers of an upstream's answer on a public
// project host (own: the writer, where the gateway's were set): its own are
// dropped from the writer, so no header is sent twice; with replace (REST,
// Auth) the upstream's are replaced by the gateway's and its credentials
// flag dropped, otherwise (a function, Realtime) the upstream's stand.
func corsUpstream(own, up http.Header, public, replace bool) {
	if !public {
		return
	}
	own.Del("Access-Control-Allow-Origin")
	own.Del("Access-Control-Expose-Headers")
	if replace {
		up.Del("Access-Control-Allow-Credentials")
		corsOwn(up)
	}
}

// corsPreflight reports a browser's preflight: OPTIONS with exactly one
// Access-Control-Request-Method.
func corsPreflight(r *http.Request) bool {
	return r.Method == http.MethodOptions && len(headerValues(r.Header, "Access-Control-Request-Method")) == 1
}

// answerCORSPreflight answers REST's and Auth's preflights alike for every
// path and project: the request's header list echoed when it is a
// well-formed list of names within the bounds, else the libraries' list.
func answerCORSPreflight(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	sandbox(h)
	allow := corsDefaultHeaders
	if l, ok := corsHeaderList(headerValues(r.Header, "Access-Control-Request-Headers")); ok {
		allow = l
	}
	h.Set("Access-Control-Allow-Origin", "*")
	h.Set("Access-Control-Allow-Methods", "GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS")
	h.Set("Access-Control-Allow-Headers", allow)
	h.Set("Access-Control-Max-Age", "600")
	h.Set("Vary", "Access-Control-Request-Headers")
	w.WriteHeader(http.StatusNoContent)
}

// corsHeaderList returns the one requested list, normalised to lower case
// and ", ", when it is a comma list of 1 to corsMaxNames tokens within
// corsMaxList bytes.
func corsHeaderList(vs []string) (string, bool) {
	if len(vs) != 1 || len(vs[0]) > corsMaxList {
		return "", false
	}
	names := strings.Split(vs[0], ",")
	if len(names) > corsMaxNames {
		return "", false
	}
	for i, n := range names {
		n = strings.ToLower(strings.Trim(n, " \t"))
		if n == "" || strings.Trim(n, "abcdefghijklmnopqrstuvwxyz0123456789!#$%&'*+-.^_`|~") != "" {
			return "", false
		}
		names[i] = n
	}
	return strings.Join(names, ", "), true
}
