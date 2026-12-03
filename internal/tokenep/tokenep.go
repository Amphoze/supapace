// Package tokenep redeems an authorization code at an OpenID Connect token
// endpoint: the one outbound call of the dashboard's code flow, made by the
// node daemon. The endpoint is the operator's registration, never a value of
// a request or of a token. One bounded request: https only, no proxy, no
// redirect followed, no connection kept, one attempt.
//
// Errors are ErrRefused or ErrUnavailable, each wrapped with a fixed reason:
// nothing the endpoint sent, and nothing of the request, is ever in one.
package tokenep

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// Request is one exchange. Everything but Code and Verifier is the
// operator's registration.
type Request struct {
	URL          string // the token endpoint: https, a host, no user information, no fragment
	ClientID     string
	ClientSecret string // "": a public client; otherwise sent as HTTP Basic
	RedirectURI  string // the one registered at the issuer
	Code         string
	Verifier     string // the PKCE verifier of the attempt
	CAPEM        string // "": the system's authorities; otherwise the only ones trusted
}

var (
	// ErrRefused: the endpoint answered and gave no ID token for the code (a
	// 4xx, an answer without one), or the code or verifier has no form to send.
	ErrRefused = errors.New("tokenep: no ID token for the code")
	// ErrUnavailable: no usable answer (the address, the connection, the
	// certificate, the time, a redirect, a 5xx, an answer too large or not JSON).
	ErrUnavailable = errors.New("tokenep: no usable answer from the token endpoint")
)

// The bounds of the request; a variable where a test shortens it.
var timeout = 5 * time.Second

const (
	maxHeader  = 16 << 10
	maxBody    = 64 << 10
	maxIDToken = 8 << 10
)

var (
	verifierRE = regexp.MustCompile(`^[A-Za-z0-9._~-]{43,128}$`)
	idTokenRE  = regexp.MustCompile(`^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$`)
)

// validCode: 1 to 4096 bytes of printable ASCII without a space.
func validCode(s string) bool {
	return s != "" && len(s) <= 4096 && !strings.ContainsFunc(s, func(r rune) bool { return r < 0x21 || r > 0x7e })
}

func refused(why string) error     { return fmt.Errorf("%w: %s", ErrRefused, why) }
func unavailable(why string) error { return fmt.Errorf("%w: %s", ErrUnavailable, why) }

// Exchange posts the code to r.URL and returns the answer's id_token: at most
// 8 KiB of the token alphabet, unverified — the caller's verifier decides
// whether it signs anyone in. It returns within 5 s.
func Exchange(ctx context.Context, r Request) (string, error) {
	u, err := url.Parse(r.URL)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Opaque != "" || u.Fragment != "" {
		return "", unavailable("the token endpoint is not an https URL")
	}
	if !validCode(r.Code) || !verifierRE.MatchString(r.Verifier) {
		return "", refused("the code or the verifier has no form to send")
	}
	tc := &tls.Config{MinVersion: tls.VersionTLS12}
	if r.CAPEM != "" {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM([]byte(r.CAPEM)) {
			return "", unavailable("the token endpoint's authority file holds no certificate")
		}
		tc.RootCAs = pool
	}
	hc := &http.Client{
		Transport: &http.Transport{Proxy: nil, TLSClientConfig: tc, DisableKeepAlives: true, MaxResponseHeaderBytes: maxHeader,
			DialContext: (&net.Dialer{Timeout: timeout}).DialContext, TLSHandshakeTimeout: timeout},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Timeout:       timeout, // the whole exchange, the body's reading included
	}
	defer hc.CloseIdleConnections()
	form := url.Values{"grant_type": {"authorization_code"}, "code": {r.Code}, "redirect_uri": {r.RedirectURI}, "code_verifier": {r.Verifier}}
	if r.ClientSecret == "" {
		form.Set("client_id", r.ClientID)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), strings.NewReader(form.Encode()))
	if err != nil {
		return "", unavailable("the request could not be made")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "supapaced")
	if r.ClientSecret != "" {
		// RFC 6749 2.3.1: each part form-encoded, then Basic.
		req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString(
			[]byte(url.QueryEscape(r.ClientID)+":"+url.QueryEscape(r.ClientSecret))))
	}
	resp, err := hc.Do(req)
	if err != nil {
		return "", unavailable(why(ctx, err))
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode >= 300 && resp.StatusCode < 400:
		return "", unavailable("the token endpoint answered a redirect, which is not followed")
	case resp.StatusCode >= 400 && resp.StatusCode < 500:
		return "", refused(fmt.Sprintf("the token endpoint answered HTTP %d", resp.StatusCode))
	case resp.StatusCode != http.StatusOK:
		return "", unavailable(fmt.Sprintf("the token endpoint answered HTTP %d", resp.StatusCode))
	}
	if mt, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type")); err != nil || mt != "application/json" {
		return "", unavailable("the token endpoint's answer is not application/json")
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	switch {
	case err != nil:
		return "", unavailable(why(ctx, err))
	case len(b) > maxBody:
		return "", unavailable(fmt.Sprintf("the token endpoint's answer is over %d bytes", maxBody))
	}
	var a struct {
		IDToken *string `json:"id_token"`
	}
	if err := json.Unmarshal(b, &a); err != nil {
		return "", unavailable("the token endpoint's answer is not a JSON object")
	}
	if a.IDToken == nil || len(*a.IDToken) > maxIDToken || !idTokenRE.MatchString(*a.IDToken) {
		return "", refused("the token endpoint's answer holds no ID token of at most 8 KiB")
	}
	return *a.IDToken, nil
}

// why names a failed request by a fixed text: the HTTP client's errors quote
// the address and, for a malformed answer, what the endpoint sent.
func why(ctx context.Context, err error) string {
	var dns *net.DNSError
	var cert *tls.CertificateVerificationError
	var rec tls.RecordHeaderError
	var ne net.Error
	switch {
	case ctx.Err() != nil:
		return "the request was cancelled"
	case errors.As(err, &ne) && ne.Timeout():
		return fmt.Sprintf("no answer within %v", timeout)
	case errors.As(err, &dns):
		return "the host name does not resolve"
	case errors.As(err, &cert):
		return "the token endpoint's certificate is not trusted"
	case errors.As(err, &rec):
		return "the token endpoint does not speak TLS"
	}
	return "the connection failed or the answer is not HTTP/1.1"
}
