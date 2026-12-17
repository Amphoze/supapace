// Package routes is the gateway route file: the table of projects the gateway
// serves, written by the agent and read by the gateway.
package routes

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"github.com/Amphoze/supapace/internal/nodecfg"
)

type File struct {
	Generation int64              `json:"generation"`
	Domain     string             `json:"domain"`
	Projects   map[string]Project `json:"projects"`
	IdleStopS  int                `json:"idle_stop_s,omitempty"` // 0: the gateway reports no idle project; at most 86400
	// FnIdleStopS: a function runtime's idle period in seconds, written on a
	// development node only; 0: the gateway's own (its workers' wall time
	// and five minutes).
	FnIdleStopS int `json:"fn_idle_stop_s,omitempty"`
	// The node's service upstreams: "http://<ipv4>:5000" and "http://<ipv4>:4000";
	// empty while no project has the service.
	Storage  string `json:"storage,omitempty"`
	Realtime string `json:"realtime,omitempty"`
}

type Project struct {
	State     string   `json:"state"` // "active" | "draining" | "asleep" | "stopped"
	Rest      string   `json:"rest"`  // "http://<ipv4>:3000"
	UserRoles []string `json:"user_roles"`
	Keys      []Key    `json:"keys"`
	Aud       []string `json:"aud,omitempty"` // at most 8; an issuer token must carry one
	// DefaultRole: the role of an issuer token that carries none; absent:
	// such a token is refused. One of UserRoles; the gateway gives it to no
	// token while Aud is empty.
	DefaultRole string `json:"default_role,omitempty"`
	Rate        *Rate  `json:"rate,omitempty"` // the project's request bucket
	// A service's member; absent: the service is off and its paths answer 404.
	Storage   *StorageRoute   `json:"storage,omitempty"`
	Realtime  *RealtimeRoute  `json:"realtime,omitempty"`
	Functions *FunctionsRoute `json:"functions,omitempty"`
	Auth      *AuthRoute      `json:"auth,omitempty"`
}

// Rate is a token bucket: refilled at RPS a second, holding at most Burst.
type Rate struct {
	RPS   int `json:"rps"`
	Burst int `json:"burst"`
}

type StorageRoute struct {
	State     string `json:"state"`     // "active" | "read_only"
	SignKID   string `json:"sign_kid"`  // the project's URL-signing key id
	BodyMB    int    `json:"body_mb"`   // upload cap: the project's file size limit, 1 to 5120
	Resumable int    `json:"resumable"` // requests in flight on the resumable routes, 1 to 6
}

// RealtimeRoute: the project's socket cap, and bytes a second per socket,
// each way.
type RealtimeRoute struct {
	Sockets   int `json:"sockets"`     // 1 to 2048
	BytesPerS int `json:"bytes_per_s"` // 1 to 1<<30
}

type FunctionsRoute struct {
	State    string        `json:"state"` // "active" | "asleep"
	Addr     string        `json:"addr"`  // "http://<ipv4>:9000"
	EnvGen   int64         `json:"env_gen"`
	InFlight int           `json:"in_flight"` // 1 to 1024
	Fns      map[string]Fn `json:"fns"`       // slug → function; at most 64
}

// AuthRoute: the project's Auth server.
type AuthRoute struct {
	Addr string `json:"addr"` // "http://<ipv4>:9999"
}

type Fn struct {
	VerifyJWT bool `json:"verify_jwt"`
}

// Bounds of the service members (the services' own figures are svccfg's).
const (
	maxBodyMB, maxResumable, maxSockets, maxBytesPerS, maxInFlight, maxFns = 5120, 6, 2048, 1 << 30, 1024, 64
)

// slugRE is a function's slug.
var slugRE = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]{0,63}$`)

type Key struct {
	KID   string `json:"kid"`
	Class string `json:"class"` // "anon" | "service_role" | "issuer" | "auth"
	Kty   string `json:"kty"`   // "RSA"
	N     string `json:"n"`
	E     string `json:"e"`
}

var refRE = regexp.MustCompile(`^[a-z0-9]{20}$`)

// Parse decodes a route file strictly: trailing data, unknown fields, a
// generation below 1, a domain that is not lowercase DNS labels, an idle
// period outside 0-86400 seconds, a malformed ref, an unknown state, a rest
// URL other than http://<ipv4>:3000 (every state needs one), more than 8
// audiences or one that is not 1-255 printable bytes, a rate outside rps
// 1-100000 and burst rps to 10 x rps, or a project without both an anon and
// a service_role key are errors. A table with no projects is valid.
func Parse(b []byte) (File, error) {
	var f File
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		return File{}, fmt.Errorf("routes: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return File{}, errors.New("routes: trailing data")
	}
	if err := f.validate(); err != nil {
		return File{}, err
	}
	return f, nil
}

// Marshal encodes the file; it refuses a file Parse would reject, so a writer
// never installs a table the gateway would ignore.
func (f File) Marshal() ([]byte, error) {
	if err := f.validate(); err != nil {
		return nil, err
	}
	return json.Marshal(f)
}

func (f File) validate() error {
	if f.Generation < 1 || !nodecfg.ValidDomain(f.Domain) {
		return fmt.Errorf("routes: generation %d or domain %q: not a valid table", f.Generation, f.Domain)
	}
	if f.IdleStopS < 0 || f.IdleStopS > 86400 {
		return fmt.Errorf("routes: idle_stop_s %d is not 0-86400", f.IdleStopS)
	}
	if f.FnIdleStopS < 0 || f.FnIdleStopS > 86400 {
		return fmt.Errorf("routes: fn_idle_stop_s %d is not 0-86400", f.FnIdleStopS)
	}
	for ref, p := range f.Projects {
		if !refRE.MatchString(ref) {
			return fmt.Errorf("routes: bad ref %q", ref)
		}
		switch p.State {
		case "active", "draining", "asleep", "stopped":
		default:
			return fmt.Errorf("routes: %s: bad state %q", ref, p.State)
		}
		if len(p.Aud) > 8 {
			return fmt.Errorf("routes: %s: %d audiences, at most 8", ref, len(p.Aud))
		}
		for _, a := range p.Aud {
			if !printable(a, 255) {
				return fmt.Errorf("routes: %s: audience is not 1-255 printable bytes", ref)
			}
		}
		if p.DefaultRole != "" && !slices.Contains(p.UserRoles, p.DefaultRole) {
			return fmt.Errorf("routes: %s: default role is not one of the project's user roles", ref)
		}
		if r := p.Rate; r != nil && (r.RPS < 1 || r.RPS > 100000 || r.Burst < r.RPS || r.Burst > 10*r.RPS) {
			return fmt.Errorf("routes: %s: rate %d/%d: rps 1-100000, burst rps to 10 x rps", ref, r.RPS, r.Burst)
		}
		host, ok := strings.CutPrefix(p.Rest, "http://")
		if ok {
			host, ok = strings.CutSuffix(host, ":3000")
		}
		if a, err := netip.ParseAddr(host); !ok || err != nil || !a.Is4() {
			return fmt.Errorf("routes: %s: rest %q is not http://<ipv4>:3000", ref, p.Rest)
		}
		var anon, service bool
		for _, k := range p.Keys {
			switch k.Class {
			case "anon":
				anon = true
			case "service_role":
				service = true
			case "issuer", "auth":
			default:
				return fmt.Errorf("routes: %s: key %q: bad class %q", ref, k.KID, k.Class)
			}
			if k.KID == "" || k.Kty != "RSA" {
				return fmt.Errorf("routes: %s: key %q: kid empty or kty not RSA", ref, k.KID)
			}
		}
		if !anon || !service {
			return fmt.Errorf("routes: %s: an anon and a service_role key are required", ref)
		}
		if err := f.validateServices(ref, p); err != nil {
			return err
		}
	}
	for _, u := range []struct{ name, url, port string }{{"storage", f.Storage, "5000"}, {"realtime", f.Realtime, "4000"}} {
		if u.url != "" && !upstream(u.url, u.port) {
			return fmt.Errorf("routes: %s %q is not http://<ipv4>:%s", u.name, u.url, u.port)
		}
	}
	return nil
}

// validateServices: a member needs the node's upstream of its service (a
// function's is in the member) and every figure within its bounds.
func (f File) validateServices(ref string, p Project) error {
	if s := p.Storage; s != nil {
		switch {
		case f.Storage == "":
			return fmt.Errorf("routes: %s: a storage member without the node's storage upstream", ref)
		case s.State != "active" && s.State != "read_only":
			return fmt.Errorf("routes: %s: storage: bad state %q", ref, s.State)
		case !printable(s.SignKID, 255):
			return fmt.Errorf("routes: %s: storage: sign_kid is not 1-255 printable bytes", ref)
		case s.BodyMB < 1 || s.BodyMB > maxBodyMB:
			return fmt.Errorf("routes: %s: storage: body_mb %d is not 1-%d", ref, s.BodyMB, maxBodyMB)
		case s.Resumable < 1 || s.Resumable > maxResumable:
			return fmt.Errorf("routes: %s: storage: resumable %d is not 1-%d", ref, s.Resumable, maxResumable)
		}
	}
	if r := p.Realtime; r != nil {
		switch {
		case f.Realtime == "":
			return fmt.Errorf("routes: %s: a realtime member without the node's realtime upstream", ref)
		case r.Sockets < 1 || r.Sockets > maxSockets:
			return fmt.Errorf("routes: %s: realtime: sockets %d is not 1-%d", ref, r.Sockets, maxSockets)
		case r.BytesPerS < 1 || r.BytesPerS > maxBytesPerS:
			return fmt.Errorf("routes: %s: realtime: bytes_per_s %d is not 1-%d", ref, r.BytesPerS, maxBytesPerS)
		}
	}
	if a := p.Auth; a != nil && !upstream(a.Addr, "9999") {
		return fmt.Errorf("routes: %s: auth: addr %q is not http://<ipv4>:9999", ref, a.Addr)
	}
	if fn := p.Functions; fn != nil {
		switch {
		case fn.State != "active" && fn.State != "asleep":
			return fmt.Errorf("routes: %s: functions: bad state %q", ref, fn.State)
		case !upstream(fn.Addr, "9000"):
			return fmt.Errorf("routes: %s: functions: addr %q is not http://<ipv4>:9000", ref, fn.Addr)
		case fn.EnvGen < 0:
			return fmt.Errorf("routes: %s: functions: env_gen %d is negative", ref, fn.EnvGen)
		case fn.InFlight < 1 || fn.InFlight > maxInFlight:
			return fmt.Errorf("routes: %s: functions: in_flight %d is not 1-%d", ref, fn.InFlight, maxInFlight)
		case len(fn.Fns) > maxFns:
			return fmt.Errorf("routes: %s: functions: %d functions, at most %d", ref, len(fn.Fns), maxFns)
		}
		for slug := range fn.Fns {
			if !slugRE.MatchString(slug) {
				return fmt.Errorf("routes: %s: functions: bad slug %.64q", ref, slug)
			}
		}
	}
	return nil
}

// upstream reports whether u is http://<ipv4>:<port>.
func upstream(u, port string) bool {
	host, ok := strings.CutPrefix(u, "http://")
	if ok {
		host, ok = strings.CutSuffix(host, ":"+port)
	}
	a, err := netip.ParseAddr(host)
	return ok && err == nil && a.Is4()
}

// printable: 1 to max bytes of 0x20 to 0x7e.
func printable(s string, max int) bool {
	if len(s) == 0 || len(s) > max {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}
