package outside

import (
	"bufio"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// The Auth lab: a mail catcher and an identity provider for the Auth
// servers of the node, at the client's first address under the names the
// node gives them (mail.<domain>, idp.<domain>). The suite starts it with the
// probe "authlab" (a certificate the node CA signed, the accepted mail
// accounts, the provider's client), reads what arrived with "mail", and a
// reset empties the record. Any source may connect to its ports: the Auth
// servers arrive from the node's address after its translation.
const (
	SMTPPort, SMTPSPort, IdPPort = 587, 465, 443

	mailMax    = 64
	mailBytes  = 256 << 10
	idpHitsMax = 256
	smtpIdle   = 30 * time.Second
)

// Mail is one message the catcher took: the account that sent it, the
// envelope and the message as sent (dot-unstuffed).
type Mail struct {
	User string    `json:"user"`
	From string    `json:"from"`
	To   []string  `json:"to"`
	Data string    `json:"data"`
	TLS  string    `json:"tls"` // "implicit" (465) or "starttls" (587)
	At   time.Time `json:"at"`
}

// IdPHit is one request the identity provider answered.
type IdPHit struct {
	Method string `json:"method"`
	Path   string `json:"path"`
	Basic  bool   `json:"basic,omitempty"` // client credentials accepted
}

// IdPUser is the provider's one user.
var IdPUser = map[string]any{"sub": "idp-user-0001", "email": "idp-user@sp.test", "email_verified": true,
	"name": "Lab User", "preferred_username": "labuser"}

type authLab struct {
	mu       sync.Mutex
	cert     *tls.Certificate
	accounts map[string]string
	clientID string
	secret   string
	mail     []Mail
	hits     []IdPHit
	codes    map[string]bool
	tokens   map[string]bool
	n        int
	started  bool
	addrs    [3]string // where the submission, implicit TLS and provider ports listen
}

// labPorts are the lab's ports (other ones in the package's own tests).
var labPorts = [3]int{SMTPPort, SMTPSPort, IdPPort}

// startAuthLab takes the probe's certificate and accounts (again: a later
// probe replaces them) and opens the three listeners once.
func (s *Server) startAuthLab(q Request) error {
	cert, err := tls.X509KeyPair([]byte(q.Cert), []byte(q.Key))
	if err != nil {
		return errors.New("the certificate or its key does not load")
	}
	if len(q.Accounts) == 0 || q.ClientID == "" || q.ClientSecret == "" {
		return errors.New("an account and the provider's client are needed")
	}
	l := &s.lab
	l.mu.Lock()
	l.cert, l.accounts, l.clientID, l.secret = &cert, q.Accounts, q.ClientID, q.ClientSecret
	if l.codes == nil {
		l.codes, l.tokens = map[string]bool{}, map[string]bool{}
	}
	started := l.started
	l.started = true
	l.mu.Unlock()
	if started {
		return nil
	}
	addr := s.Sources[0].String()
	tc := &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		l.mu.Lock()
		defer l.mu.Unlock()
		return l.cert, nil
	}}
	listen := func(port int) (net.Listener, error) {
		return net.Listen("tcp4", net.JoinHostPort(addr, strconv.Itoa(port)))
	}
	sub, err1 := listen(labPorts[0])
	imp, err2 := listen(labPorts[1])
	idp, err3 := listen(labPorts[2])
	if err := errors.Join(err1, err2, err3); err != nil {
		for _, ln := range []net.Listener{sub, imp, idp} {
			if ln != nil {
				ln.Close()
			}
		}
		l.mu.Lock()
		l.started = false
		l.mu.Unlock()
		return fmt.Errorf("listen: %v", err)
	}
	l.mu.Lock()
	l.addrs = [3]string{sub.Addr().String(), imp.Addr().String(), idp.Addr().String()}
	l.mu.Unlock()
	go l.serveSMTP(sub, tc, false)
	go l.serveSMTP(tls.NewListener(imp, tc), tc, true)
	srv := &http.Server{Handler: l.idpHandler(), ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 30 * time.Second, TLSConfig: tc}
	go srv.ServeTLS(idp, "", "")
	return nil
}

func (l *authLab) record() ([]Mail, []IdPHit) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]Mail(nil), l.mail...), append([]IdPHit(nil), l.hits...)
}

func (l *authLab) clear() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.mail, l.hits = nil, nil
}

func (l *authLab) serveSMTP(ln net.Listener, tc *tls.Config, implicit bool) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go l.smtpSession(c, tc, implicit)
	}
}

// smtpSession is one ESMTP session: AUTH (PLAIN or LOGIN) is offered and
// required once the session is encrypted; STARTTLS on the submission port.
func (l *authLab) smtpSession(c net.Conn, tc *tls.Config, implicit bool) {
	defer c.Close()
	r, w := bufio.NewReader(c), bufio.NewWriter(c)
	say := func(line string) bool {
		c.SetWriteDeadline(time.Now().Add(smtpIdle))
		w.WriteString(line + "\r\n")
		return w.Flush() == nil
	}
	read := func() (string, bool) {
		c.SetReadDeadline(time.Now().Add(smtpIdle))
		s, err := r.ReadString('\n')
		if err != nil || len(s) > 4096 {
			return "", false
		}
		return strings.TrimRight(s, "\r\n"), true
	}
	secure, mode := implicit, "implicit"
	user := ""
	var m *Mail
	if !say("220 mail lab ESMTP") {
		return
	}
	for {
		line, ok := read()
		if !ok {
			return
		}
		verb, arg, _ := strings.Cut(line, " ")
		switch strings.ToUpper(verb) {
		case "EHLO", "HELO":
			lines := []string{"250-mail lab", "250-SIZE " + strconv.Itoa(mailBytes), "250-8BITMIME"}
			if secure {
				lines = append(lines, "250 AUTH PLAIN LOGIN")
			} else {
				lines = append(lines, "250 STARTTLS")
			}
			for _, x := range lines {
				say(x)
			}
		case "STARTTLS":
			if secure {
				say("503 already encrypted")
				continue
			}
			say("220 go ahead")
			t := tls.Server(c, tc)
			t.SetDeadline(time.Now().Add(smtpIdle))
			if t.Handshake() != nil {
				return
			}
			c, r, w = t, bufio.NewReader(t), bufio.NewWriter(t)
			secure, mode, user, m = true, "starttls", "", nil
		case "AUTH":
			if !secure {
				say("538 encryption required")
				continue
			}
			mech, ini, _ := strings.Cut(arg, " ")
			var u, p string
			switch strings.ToUpper(mech) {
			case "PLAIN":
				if ini == "" {
					say("334 ")
					if ini, ok = read(); !ok {
						return
					}
				}
				b, err := base64.StdEncoding.DecodeString(ini)
				parts := strings.Split(string(b), "\x00")
				if err != nil || len(parts) != 3 {
					say("501 malformed")
					continue
				}
				u, p = parts[1], parts[2]
			case "LOGIN":
				ub, pb := []byte(nil), []byte(nil)
				say("334 VXNlcm5hbWU6")
				x, ok := read()
				if !ok {
					return
				}
				ub, _ = base64.StdEncoding.DecodeString(x)
				say("334 UGFzc3dvcmQ6")
				if x, ok = read(); !ok {
					return
				}
				pb, _ = base64.StdEncoding.DecodeString(x)
				u, p = string(ub), string(pb)
			default:
				say("504 unknown mechanism")
				continue
			}
			l.mu.Lock()
			want, known := l.accounts[u]
			l.mu.Unlock()
			if !known || subtle.ConstantTimeCompare([]byte(want), []byte(p)) != 1 {
				say("535 authentication failed")
				continue
			}
			user = u
			say("235 authenticated")
		case "MAIL":
			if user == "" {
				say("530 authentication required")
				continue
			}
			m = &Mail{User: user, From: addrOf(arg), TLS: mode}
			say("250 ok")
		case "RCPT":
			if m == nil {
				say("503 MAIL first")
				continue
			}
			m.To = append(m.To, addrOf(arg))
			say("250 ok")
		case "DATA":
			if m == nil || len(m.To) == 0 {
				say("503 RCPT first")
				continue
			}
			say("354 end with .")
			var b strings.Builder
			for {
				x, ok := read()
				if !ok {
					return
				}
				if x == "." {
					break
				}
				x = strings.TrimPrefix(x, ".")
				if b.Len()+len(x) < mailBytes {
					b.WriteString(x + "\n")
				}
			}
			m.Data, m.At = b.String(), time.Now().UTC()
			l.mu.Lock()
			if len(l.mail) < mailMax {
				l.mail = append(l.mail, *m)
			}
			l.mu.Unlock()
			m = nil
			say("250 queued")
		case "RSET":
			m = nil
			say("250 ok")
		case "NOOP":
			say("250 ok")
		case "QUIT":
			say("221 bye")
			return
		default:
			say("502 not implemented")
		}
	}
}

// addrOf is the address of "FROM:<a> ..." or "TO:<a>".
func addrOf(arg string) string {
	_, a, _ := strings.Cut(arg, "<")
	a, _, _ = strings.Cut(a, ">")
	return a
}

// idpHandler is a provider of the shape of GoTrue's keycloak type, under any
// realm: /realms/<r>/protocol/openid-connect/{auth,token,userinfo}. Its login
// page signs the one user in at once and sends the browser back with a code;
// the code and the client's credentials buy a token; the token the user.
func (l *authLab) idpHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rest, ok := strings.CutPrefix(r.URL.Path, "/realms/")
		_, end, ok2 := strings.Cut(rest, "/protocol/openid-connect/")
		hit := IdPHit{Method: r.Method, Path: r.URL.Path}
		reply := func(code int, v any) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(code)
			json.NewEncoder(w).Encode(v)
		}
		l.mu.Lock()
		defer func() {
			if len(l.hits) < idpHitsMax {
				l.hits = append(l.hits, hit)
			}
			l.mu.Unlock()
		}()
		switch {
		case !ok || !ok2:
			reply(404, map[string]string{"error": "not found"})
		case end == "auth" && r.Method == http.MethodGet:
			q := r.URL.Query()
			back, err := url.Parse(q.Get("redirect_uri"))
			if err != nil || back.Scheme != "https" || q.Get("client_id") != l.clientID || q.Get("state") == "" {
				reply(400, map[string]string{"error": "invalid_request"})
				return
			}
			l.n++
			code := "labcode-" + strconv.Itoa(l.n)
			l.codes[code] = true
			v := back.Query()
			v.Set("code", code)
			v.Set("state", q.Get("state"))
			back.RawQuery = v.Encode()
			http.Redirect(w, r, back.String(), http.StatusFound)
		case end == "token" && r.Method == http.MethodPost:
			id, sec, basic := r.BasicAuth()
			if !basic {
				r.ParseForm()
				id, sec = r.PostForm.Get("client_id"), r.PostForm.Get("client_secret")
			}
			code := r.PostFormValue("code")
			if id != l.clientID || subtle.ConstantTimeCompare([]byte(sec), []byte(l.secret)) != 1 {
				reply(401, map[string]string{"error": "invalid_client"})
				return
			}
			hit.Basic = true
			if !l.codes[code] {
				reply(400, map[string]string{"error": "invalid_grant"})
				return
			}
			delete(l.codes, code)
			tok := "labtoken-" + strconv.Itoa(l.n)
			l.tokens[tok] = true
			reply(200, map[string]any{"access_token": tok, "token_type": "Bearer", "expires_in": 300, "refresh_token": tok + "-refresh"})
		case end == "userinfo" && r.Method == http.MethodGet:
			tok, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
			if !l.tokens[tok] {
				reply(401, map[string]string{"error": "invalid_token"})
				return
			}
			reply(200, IdPUser)
		default:
			reply(404, map[string]string{"error": "not found"})
		}
	})
}
