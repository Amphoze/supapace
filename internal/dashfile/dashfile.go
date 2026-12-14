// Package dashfile is the gateway's dashboard file: the node's sign-in issuer,
// the revocations and browser log-outs still in force, every live project's
// members and invitations, and the node's dashboard admins. One writer renders
// it whole; the gateway reads it with Parse, which is strict — every member
// exactly once and in its exact spelling, nothing unknown, nothing trailing —
// and enforces every cap while it reads, before it builds the value.
package dashfile

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/Amphoze/supapace/internal/dashcfg"
	"github.com/Amphoze/supapace/internal/mailaddr"
	"github.com/Amphoze/supapace/internal/nodecfg"
)

type File struct {
	Generation   int64              `json:"generation"`
	Node         string             `json:"node"`
	StudioDomain string             `json:"studio_domain"`
	Studio       string             `json:"studio"`
	Issuer       *Issuer            `json:"issuer"`
	Revoked      []Revocation       `json:"revoked"`
	Projects     map[string]Project `json:"projects"`
	// LoggedOut is absent when empty, so a node without log-outs writes the
	// file it always did.
	LoggedOut []LogOut `json:"logged_out,omitempty"`
	// Admins are the node's dashboard admins, absent when there are none.
	Admins []Admin `json:"admins,omitempty"`
}

// Admin is a dashboard admin: a principal that may change any live project's
// members from the dashboard. Email, absent when unknown, is a label in Email
// form.
type Admin struct {
	Iss   string `json:"iss"`
	Sub   string `json:"sub"`
	Email string `json:"email,omitempty"`
}

type Issuer struct {
	Iss            string      `json:"iss"`
	ClientID       string      `json:"client_id"`
	AuthorizeURL   string      `json:"authorize_url"`
	EndSessionURL  string      `json:"end_session_url"`
	SessionSeconds int64       `json:"session_seconds"`
	Keys           []IssuerKey `json:"keys"`
	// Flow is absent for the implicit flow (the file of a node that uses it
	// is what it always was) and FlowCode for the authorization-code flow.
	Flow string `json:"flow,omitempty"`
}

// FlowCode is Issuer.Flow of the authorization-code flow.
const FlowCode = "code"

// IssuerKey is one RSA key of the issuer, every one a dashboard key. The gateway
// converts each when it loads the table; this package takes nothing of the
// token code.
type IssuerKey struct {
	Kid string `json:"kid"`
	Kty string `json:"kty"`
	N   string `json:"n"`
	E   string `json:"e"`
}

// Revocation refuses every session of the principal issued before NotBefore
// (whole seconds, rounded up from the stored time).
type Revocation struct {
	Iss       string `json:"iss"`
	Sub       string `json:"sub"`
	NotBefore int64  `json:"not_before"`
}

// LogOut refuses the sessions of the principal made in one browser (Browser,
// a browser id; "" every browser of the principal) before NotBefore (unix
// seconds).
type LogOut struct {
	Iss       string `json:"iss"`
	Sub       string `json:"sub"`
	Browser   string `json:"browser"`
	NotBefore int64  `json:"not_before"`
}

type Project struct {
	Name    string   `json:"name"`
	Members []Member `json:"members"`
	// MCP is present only while the project's MCP endpoint is on, at the
	// node and at the project; absent, the endpoint is not served.
	MCP *MCP `json:"mcp,omitempty"`
	// Invites are the project's unexpired invitations, absent when none.
	Invites []Invite `json:"invites,omitempty"`
}

// Invite is an invitation: the person who signs in from Iss with Email (in
// Email form) becomes a member with Role. Exp is when it lapses (unix seconds).
type Invite struct {
	Iss   string `json:"iss"`
	Email string `json:"email"`
	Role  string `json:"role"`
	Exp   int64  `json:"exp"`
}

// Email gives the form an e-mail address is kept and compared in: ASCII letters
// lowered. ok is false unless it is 3 to MaxEmailBytes bytes of printable ASCII
// (0x21 to 0x7e) with exactly one '@', not first and not last.
func Email(s string) (string, bool) { return mailaddr.Form(s) }

// MaxEmailBytes is the longest e-mail address.
const MaxEmailBytes = mailaddr.MaxBytes

// email: absent, or in Email form.
func email(s string, required bool) bool {
	f, ok := Email(s)
	return s == "" && !required || ok && f == s
}

// MCP is a project's MCP endpoint: its unexpired tokens.
type MCP struct {
	Tokens []MCPToken `json:"tokens"`
}

// MCPToken is one token of a member: Member is the member's index in the
// project's Members, SHA256 the hex SHA-256 of the token's text (never the
// text), Role the member's role when it was issued, Iat and Exp unix seconds.
type MCPToken struct {
	ID       string `json:"id"`
	Member   int    `json:"member"`
	Role     string `json:"role"`
	SHA256   string `json:"sha256"`
	ReadOnly bool   `json:"read_only"` // the token cannot write, whatever its role
	Iat      int64  `json:"iat"`
	Exp      int64  `json:"exp"`
}

// Member is a member of a project. Email, absent when unknown, is a label in
// Email form.
type Member struct {
	Iss   string `json:"iss"`
	Sub   string `json:"sub"`
	Role  string `json:"role"`
	Email string `json:"email,omitempty"`
}

// The caps: rows, then string lengths in bytes before encoding (an issuer or
// a subject is 1 to 255 bytes). With every string at its cap and every byte of
// it written as six, the largest file they allow is under MaxBytes, the bound
// of Parse's input, of Marshal's output and of the gateway's read.
const MaxProjects, MaxMembers, MaxRevocations, MaxKeys = 4096, 256, 4096, 16
const MaxLogOuts = 4096
const MaxAdmins = 64
const MaxInvites, MaxInviteRows = 64, 4096                               // per project, the whole file
const MaxMemberRows = 16384                                              // the whole file
const MaxMCPTokens, MaxMCPTokensPerMember, MaxMCPTokenRows = 32, 4, 4096 // per project, per member of it, the whole file
const MaxBytes = 120 << 20
const MaxClientIDBytes, MaxURLBytes, MaxKidBytes, MaxNBytes, MaxEBytes, MaxNameBytes, MaxNodeBytes = 255, 2048, 255, 1400, 16, 64, 255

// maxSessionSeconds is the longest session an issuer row may set (8 h).
const maxSessionSeconds = 8 * 3600

// MaxLogOutAhead is how far ahead of now, in seconds, a log-out's not_before
// may be: the longest session and a minute. A row further ahead would hold a
// place, and refuse a browser's sessions, past any session's life. This
// package reads no clock: the gateway checks it when it loads the file.
const MaxLogOutAhead = maxSessionSeconds + 60

var refRE = regexp.MustCompile(`^[a-z0-9]{20}$`)
var browserRE = regexp.MustCompile(`^[A-Za-z0-9_-]{22}$`)
var tokIDRE, sha256RE = regexp.MustCompile(`^[0-9a-f]{16}$`), regexp.MustCompile(`^[0-9a-f]{64}$`)

// Parse reads the file strictly and validates it.
func Parse(b []byte) (File, error) {
	if len(b) > MaxBytes {
		return File{}, fmt.Errorf("dashfile: %d bytes, more than %d", len(b), MaxBytes)
	}
	if !utf8.Valid(b) {
		return File{}, errors.New("dashfile: not UTF-8")
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	if err := walk(dec, fileShape); err != nil {
		return File{}, fmt.Errorf("dashfile: %w", err)
	}
	var f File // Unmarshal refuses trailing data
	if err := json.Unmarshal(b, &f); err != nil {
		return File{}, fmt.Errorf("dashfile: %w", err)
	}
	if err := f.validate(); err != nil {
		return File{}, err
	}
	return f, nil
}

// Marshal validates f and writes its one form: members in declaration order,
// projects sorted by ref, empty collections as [] and {}. It refuses an output
// of more than MaxBytes.
func (f File) Marshal() ([]byte, error) { return f.marshal(MaxBytes) }

func (f File) marshal(max int) ([]byte, error) {
	if err := f.validate(); err != nil {
		return nil, err
	}
	if f.Revoked == nil {
		f.Revoked = []Revocation{}
	}
	ps := make(map[string]Project, len(f.Projects))
	for ref, p := range f.Projects {
		if p.Members == nil {
			p.Members = []Member{}
		}
		if p.MCP != nil && p.MCP.Tokens == nil {
			p.MCP = &MCP{Tokens: []MCPToken{}}
		}
		ps[ref] = p
	}
	f.Projects = ps
	if f.Issuer != nil && f.Issuer.Keys == nil {
		iss := *f.Issuer
		iss.Keys = []IssuerKey{}
		f.Issuer = &iss
	}
	b, err := json.Marshal(f)
	if err == nil && len(b) > max {
		return nil, fmt.Errorf("dashfile: %d bytes, more than %d", len(b), max)
	}
	return b, err
}

// within: at most max bytes, and at least one when required.
func within(s string, required bool, max int) bool { return len(s) <= max && (s != "" || !required) }

// principal: 1 to 255 bytes of printable ASCII, as an issuer and a subject are.
func principal(s string) bool {
	if len(s) < 1 || len(s) > 255 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

func validRole(r string) bool {
	return r == dashcfg.RoleOwner || r == dashcfg.RoleDeveloper || r == dashcfg.RoleReadOnly
}

// validStudio: exactly http://<IPv4>:<StudioPort> (ParseAddr takes dotted decimal alone, no leading zero).
func validStudio(s string) bool {
	host, ok := strings.CutPrefix(s, "http://")
	if !ok {
		return false
	}
	host, ok = strings.CutSuffix(host, ":"+strconv.Itoa(dashcfg.StudioPort))
	if !ok {
		return false
	}
	a, err := netip.ParseAddr(host)
	return err == nil && a.Is4()
}

func (f File) validate() error {
	var errs []error
	bad := func(format string, a ...any) { errs = append(errs, fmt.Errorf("dashfile: "+format, a...)) }
	if f.Generation < 1 {
		bad("generation %d below 1", f.Generation)
	}
	if !within(f.Node, true, MaxNodeBytes) {
		bad("node: empty or more than %d bytes", MaxNodeBytes)
	}
	if !nodecfg.ValidDomain(f.StudioDomain) {
		bad("studio_domain %q is not a domain name", f.StudioDomain)
	}
	if !validStudio(f.Studio) {
		bad("studio %q is not http://<IPv4>:%d", f.Studio, dashcfg.StudioPort)
	}
	if is := f.Issuer; is != nil {
		if !principal(is.Iss) || !within(is.ClientID, true, MaxClientIDBytes) ||
			!within(is.AuthorizeURL, true, MaxURLBytes) || !within(is.EndSessionURL, false, MaxURLBytes) {
			bad("issuer: iss, client_id and authorize_url are required; iss and client_id at most 255 bytes, each URL at most %d", MaxURLBytes)
		}
		if is.SessionSeconds < 1 || is.SessionSeconds > maxSessionSeconds {
			bad("issuer: session_seconds %d outside 1 to %d", is.SessionSeconds, maxSessionSeconds)
		}
		if len(is.Keys) > MaxKeys {
			bad("issuer: %d keys, more than %d", len(is.Keys), MaxKeys)
		}
		if is.Flow != "" && is.Flow != FlowCode {
			bad("issuer: flow %.16q is not %q", is.Flow, FlowCode)
		}
		for _, k := range is.Keys {
			if !within(k.Kid, true, MaxKidBytes) || k.Kty != "RSA" || !within(k.N, true, MaxNBytes) || !within(k.E, true, MaxEBytes) {
				bad("issuer: key %.64q is not an RSA key with kid, n and e within their caps", k.Kid)
			}
		}
	}
	if len(f.Revoked) > MaxRevocations {
		bad("%d revocations, more than %d", len(f.Revoked), MaxRevocations)
	}
	for _, r := range f.Revoked {
		if !principal(r.Iss) || !principal(r.Sub) || r.NotBefore < 0 {
			bad("revocation of %q: bad principal or not_before", r.Sub)
		}
	}
	if len(f.LoggedOut) > MaxLogOuts {
		bad("%d log-outs, more than %d", len(f.LoggedOut), MaxLogOuts)
	}
	for _, l := range f.LoggedOut {
		if !principal(l.Iss) || !principal(l.Sub) || (l.Browser != "" && !browserRE.MatchString(l.Browser)) || l.NotBefore < 0 {
			bad("log-out of %q: bad principal, browser or not_before", l.Sub)
		}
	}
	if len(f.Admins) > MaxAdmins {
		bad("%d admins, more than %d", len(f.Admins), MaxAdmins)
	}
	admins := make(map[Admin]bool, len(f.Admins))
	for _, a := range f.Admins {
		k := Admin{Iss: a.Iss, Sub: a.Sub}
		if !principal(a.Iss) || !principal(a.Sub) || admins[k] || !email(a.Email, false) {
			bad("admin %q: bad or repeated principal, or bad e-mail", a.Sub)
		}
		admins[k] = true
	}
	if len(f.Projects) > MaxProjects {
		bad("%d projects, more than %d", len(f.Projects), MaxProjects)
	}
	rows, tokens, invites := 0, 0, 0
	for ref, p := range f.Projects {
		invites += len(p.Invites)
		if len(p.Invites) > MaxInvites {
			bad("project %s: %d invitations, more than %d", ref, len(p.Invites), MaxInvites)
		}
		inv := make(map[[2]string]bool, len(p.Invites))
		for _, in := range p.Invites {
			k := [2]string{in.Iss, in.Email}
			if !principal(in.Iss) || !email(in.Email, true) || !validRole(in.Role) || in.Exp <= 0 || inv[k] {
				bad("project %s: invitation of %q: bad or repeated issuer and e-mail, bad role or exp", ref, in.Email)
			}
			inv[k] = true
		}
		if p.MCP != nil {
			tokens += len(p.MCP.Tokens)
			if len(p.MCP.Tokens) > MaxMCPTokens {
				bad("project %s: %d MCP tokens, more than %d", ref, len(p.MCP.Tokens), MaxMCPTokens)
			}
			ids, sums, per := map[string]bool{}, map[string]bool{}, map[int]int{}
			for _, t := range p.MCP.Tokens {
				switch {
				case !tokIDRE.MatchString(t.ID) || ids[t.ID]:
					bad("project %s: MCP token id %q bad or repeated", ref, t.ID)
				case !sha256RE.MatchString(t.SHA256) || sums[t.SHA256]:
					bad("project %s: MCP token %s: sha256 bad or repeated", ref, t.ID)
				case t.Member < 0 || t.Member >= len(p.Members) || !validRole(t.Role) || t.Iat < 0 || t.Exp <= t.Iat:
					bad("project %s: MCP token %s: bad member, role or times", ref, t.ID)
				}
				ids[t.ID], sums[t.SHA256] = true, true
				if per[t.Member]++; per[t.Member] == MaxMCPTokensPerMember+1 {
					bad("project %s: more than %d MCP tokens of one member", ref, MaxMCPTokensPerMember)
				}
			}
		}
		rows += len(p.Members)
		if len(p.Name) > MaxNameBytes {
			bad("project %s: name of more than %d bytes", ref, MaxNameBytes)
		}
		if !refRE.MatchString(ref) {
			bad("project %q is not a ref", ref)
		}
		if len(p.Members) > MaxMembers {
			bad("project %s: %d members, more than %d", ref, len(p.Members), MaxMembers)
		}
		seen := make(map[[2]string]bool, len(p.Members))
		for _, m := range p.Members {
			k := [2]string{m.Iss, m.Sub}
			switch {
			case !principal(m.Iss) || !principal(m.Sub):
				bad("project %s: bad principal %q", ref, m.Sub)
			case !validRole(m.Role):
				bad("project %s: role %q", ref, m.Role)
			case seen[k]:
				bad("project %s: duplicate principal %q", ref, m.Sub)
			case !email(m.Email, false):
				bad("project %s: member %q: e-mail %.64q not in its form", ref, m.Sub, m.Email)
			}
			seen[k] = true
		}
	}
	if rows > MaxMemberRows {
		bad("%d member rows, more than %d", rows, MaxMemberRows)
	}
	if invites > MaxInviteRows {
		bad("%d invitations, more than %d", invites, MaxInviteRows)
	}
	if tokens > MaxMCPTokenRows {
		bad("%d MCP tokens, more than %d", tokens, MaxMCPTokenRows)
	}
	return errors.Join(errs...)
}

// The file's shape, for the strict first pass.
type shape struct {
	kind     byte // 's' string, 'n' number, 'b' boolean, 'o' object, 'a' array, 'm' map by ref
	fields   []string
	sub      []*shape // per field (o) or the element (a, m: sub[0])
	max      int      // a, m
	nullable bool     // o
	optional int      // o: how many of the last fields may be absent
}

var (
	str, num = &shape{kind: 's'}, &shape{kind: 'n'}
	boolean  = &shape{kind: 'b'}
	keyShape = &shape{kind: 'o', fields: []string{"kid", "kty", "n", "e"}, sub: []*shape{str, str, str, str}}
	issShape = &shape{kind: 'o', nullable: true, fields: []string{"iss", "client_id", "authorize_url", "end_session_url", "session_seconds", "keys", "flow"}, optional: 1,
		sub: []*shape{str, str, str, str, num, {kind: 'a', max: MaxKeys, sub: []*shape{keyShape}}, str}}
	revShape  = &shape{kind: 'o', fields: []string{"iss", "sub", "not_before"}, sub: []*shape{str, str, num}}
	memShape  = &shape{kind: 'o', fields: []string{"iss", "sub", "role", "email"}, optional: 1, sub: []*shape{str, str, str, str}}
	invShape  = &shape{kind: 'o', fields: []string{"iss", "email", "role", "exp"}, sub: []*shape{str, str, str, num}}
	tokShape  = &shape{kind: 'o', fields: []string{"id", "member", "role", "sha256", "read_only", "iat", "exp"}, sub: []*shape{str, num, str, str, boolean, num, num}}
	mcpShape  = &shape{kind: 'o', fields: []string{"tokens"}, sub: []*shape{{kind: 'a', max: MaxMCPTokens, sub: []*shape{tokShape}}}}
	projShape = &shape{kind: 'o', fields: []string{"name", "members", "mcp", "invites"}, optional: 2,
		sub: []*shape{str, {kind: 'a', max: MaxMembers, sub: []*shape{memShape}}, mcpShape, {kind: 'a', max: MaxInvites, sub: []*shape{invShape}}}}
	outShape   = &shape{kind: 'o', fields: []string{"iss", "sub", "browser", "not_before"}, sub: []*shape{str, str, str, num}}
	adminShape = &shape{kind: 'o', fields: []string{"iss", "sub", "email"}, optional: 1, sub: []*shape{str, str, str}}
	fileShape  = &shape{kind: 'o', fields: []string{"generation", "node", "studio_domain", "studio", "issuer", "revoked", "projects", "logged_out", "admins"}, optional: 2,
		sub: []*shape{num, str, str, str, issShape, {kind: 'a', max: MaxRevocations, sub: []*shape{revShape}}, {kind: 'm', max: MaxProjects, sub: []*shape{projShape}},
			{kind: 'a', max: MaxLogOuts, sub: []*shape{outShape}}, {kind: 'a', max: MaxAdmins, sub: []*shape{adminShape}}}}
)

// walk reads one value of shape s from dec: exact member names, each once and
// all present, no null but where allowed, and every array and map within its
// cap. Nesting is bounded by the shape.
func walk(dec *json.Decoder, s *shape) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	switch s.kind {
	case 's':
		if _, ok := tok.(string); !ok {
			return fmt.Errorf("%v where a string belongs", tok)
		}
		return nil
	case 'n':
		if _, ok := tok.(json.Number); !ok {
			return fmt.Errorf("%v where a number belongs", tok)
		}
		return nil
	case 'b':
		if _, ok := tok.(bool); !ok {
			return fmt.Errorf("%v where a boolean belongs", tok)
		}
		return nil
	case 'a':
		if tok != json.Delim('[') {
			return fmt.Errorf("%v where an array belongs", tok)
		}
		for n := 1; dec.More(); n++ {
			if n > s.max {
				return fmt.Errorf("more than %d elements", s.max)
			}
			if err := walk(dec, s.sub[0]); err != nil {
				return err
			}
		}
		_, err = dec.Token()
		return err
	}
	if tok == nil && s.nullable {
		return nil
	}
	if tok != json.Delim('{') {
		return fmt.Errorf("%v where an object belongs", tok)
	}
	seen := map[string]bool{}
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return err
		}
		key := t.(string) // an object's key is always a string
		if seen[key] {
			return fmt.Errorf("duplicate member %q", key)
		}
		seen[key] = true
		var sub *shape
		if s.kind == 'm' {
			if len(seen) > s.max {
				return fmt.Errorf("more than %d projects", s.max)
			}
			if !refRE.MatchString(key) {
				return fmt.Errorf("project %q is not a ref", key)
			}
			sub = s.sub[0]
		} else {
			for i, f := range s.fields {
				if f == key {
					sub = s.sub[i]
				}
			}
			if sub == nil {
				return fmt.Errorf("unknown member %q", key)
			}
		}
		if err := walk(dec, sub); err != nil {
			return err
		}
	}
	if s.kind == 'o' {
		for _, f := range s.fields[:len(s.fields)-s.optional] {
			if !seen[f] {
				return fmt.Errorf("missing a member of %v", s.fields)
			}
		}
	}
	_, err = dec.Token()
	return err
}
