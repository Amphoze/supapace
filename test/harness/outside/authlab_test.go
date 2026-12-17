package outside

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/smtp"
	"net/url"
	"strings"
	"testing"
	"time"
)

// labPKI is a CA and a leaf for the lab's names, in PEM.
func labPKI(t *testing.T) (caPEM, certPEM, keyPEM string) {
	t.Helper()
	ck, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &ck.PublicKey, ck)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ = x509.ParseCertificate(caDER)
	lk, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(2), DNSNames: []string{"mail.sp.test", "idp.sp.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}, ca, &lk.PublicKey, ck)
	if err != nil {
		t.Fatal(err)
	}
	kb, _ := x509.MarshalPKCS8PrivateKey(lk)
	enc := func(typ string, b []byte) string { return string(pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: b})) }
	return enc("CERTIFICATE", caDER), enc("CERTIFICATE", der), enc("PRIVATE KEY", kb)
}

func startLab(t *testing.T) (*Server, string, *x509.CertPool) {
	t.Helper()
	old := labPorts
	labPorts = [3]int{0, 0, 0}
	t.Cleanup(func() { labPorts = old })
	s, u := helper(t)
	caPEM, cert, key := labPKI(t)
	a, ok := post(t, u, node, labTok, req(Request{Probe: "authlab", Cert: cert, Key: key,
		Accounts: map[string]string{"node-mailer": "pw-node", "project-mailer": "pw-project"}, ClientID: "lab-client", ClientSecret: "lab-secret"}))
	if !ok || a.Error != "" || !a.OK {
		t.Fatalf("authlab: %+v", a)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM([]byte(caPEM))
	return s, u, pool
}

func send(t *testing.T, c *smtp.Client, user, pw string) error {
	t.Helper()
	if err := c.Auth(smtp.PlainAuth("", user, pw, "mail.sp.test")); err != nil {
		return err
	}
	if err := c.Mail("noreply@sp.test"); err != nil {
		return err
	}
	if err := c.Rcpt("someone@sp.test"); err != nil {
		return err
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	w.Write([]byte("Subject: hi\r\n\r\n..a dotted line\r\nhttps://x.sp.test/auth/v1/verify?token=t\r\n"))
	if err := w.Close(); err != nil {
		return err
	}
	return c.Quit()
}

func TestAuthLab_MailOnBothPortsNeedsTLSAndAnAccount(t *testing.T) {
	s, u, pool := startLab(t)
	tc := &tls.Config{ServerName: "mail.sp.test", RootCAs: pool}

	// 587: no mail before STARTTLS and AUTH.
	dial := func() *smtp.Client {
		t.Helper()
		nc, err := net.Dial("tcp", s.lab.addrs[0])
		if err != nil {
			t.Fatal(err)
		}
		c, err := smtp.NewClient(nc, "mail.sp.test")
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	c := dial()
	if err := c.Mail("a@sp.test"); err == nil || !strings.HasPrefix(err.Error(), "530") {
		t.Fatalf("MAIL before AUTH: %v", err)
	}
	if err := c.StartTLS(tc); err != nil {
		t.Fatal(err)
	}
	if err := send(t, c, "node-mailer", "wrong"); err == nil || !strings.HasPrefix(err.Error(), "535") {
		t.Fatalf("a wrong password: %v", err)
	}
	c.Close()
	c = dial()
	if err := c.StartTLS(tc); err != nil {
		t.Fatal(err)
	}
	if err := send(t, c, "node-mailer", "pw-node"); err != nil {
		t.Fatalf("587: %v", err)
	}

	// 465: TLS from the first byte.
	tl, err := tls.Dial("tcp", s.lab.addrs[1], tc)
	if err != nil {
		t.Fatal(err)
	}
	c, err = smtp.NewClient(tl, "mail.sp.test")
	if err != nil {
		t.Fatal(err)
	}
	if err := send(t, c, "project-mailer", "pw-project"); err != nil {
		t.Fatalf("465: %v", err)
	}

	a, _ := post(t, u, node, labTok, req(Request{Probe: "mail"}))
	if len(a.Mail) != 2 || a.Mail[0].User != "node-mailer" || a.Mail[0].TLS != "starttls" || a.Mail[1].User != "project-mailer" ||
		a.Mail[1].TLS != "implicit" || !strings.Contains(a.Mail[1].Data, "\n..a dotted line\n") || a.Mail[0].To[0] != "someone@sp.test" {
		t.Fatalf("mail: %+v", a.Mail)
	}
	post(t, u, node, labTok, req(Request{Probe: "reset"}))
	if a, _ = post(t, u, node, labTok, req(Request{Probe: "mail"})); len(a.Mail) != 0 {
		t.Fatalf("after a reset: %d mails", len(a.Mail))
	}
}

func TestAuthLab_ProviderSignsTheOneUserIn(t *testing.T) {
	s, u, pool := startLab(t)
	cl := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{ServerName: "idp.sp.test", RootCAs: pool}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	base := "https://" + s.lab.addrs[2] + "/realms/lab/protocol/openid-connect/"
	q := url.Values{"client_id": {"lab-client"}, "redirect_uri": {"https://ref.sp.test/auth/v1/callback"}, "state": {"st"}, "response_type": {"code"}}
	resp, err := cl.Get(base + "auth?" + q.Encode())
	if err != nil {
		t.Fatal(err)
	}
	loc, _ := url.Parse(resp.Header.Get("Location"))
	if resp.StatusCode != 302 || loc.Host != "ref.sp.test" || loc.Query().Get("state") != "st" || loc.Query().Get("code") == "" {
		t.Fatalf("auth: %d %s", resp.StatusCode, loc)
	}
	token := func(secret, code string) (int, map[string]any) {
		r, _ := http.NewRequest("POST", base+"token", strings.NewReader(url.Values{"grant_type": {"authorization_code"}, "code": {code}}.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.SetBasicAuth("lab-client", secret)
		resp, err := cl.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var m map[string]any
		json.NewDecoder(resp.Body).Decode(&m)
		return resp.StatusCode, m
	}
	if st, _ := token("wrong", loc.Query().Get("code")); st != 401 {
		t.Fatalf("a wrong client secret: %d", st)
	}
	st, m := token("lab-secret", loc.Query().Get("code"))
	if st != 200 || m["access_token"] == nil {
		t.Fatalf("token: %d %v", st, m)
	}
	if st, _ := token("lab-secret", loc.Query().Get("code")); st != 400 {
		t.Fatalf("a code used twice: %d", st)
	}
	r, _ := http.NewRequest("GET", base+"userinfo", nil)
	r.Header.Set("Authorization", "Bearer "+m["access_token"].(string))
	resp, err = cl.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	var user map[string]any
	json.NewDecoder(resp.Body).Decode(&user)
	if resp.StatusCode != 200 || user["email"] != IdPUser["email"] {
		t.Fatalf("userinfo: %d %v", resp.StatusCode, user)
	}
	a, _ := post(t, u, node, labTok, req(Request{Probe: "mail"}))
	if len(a.IdP) != 5 {
		t.Fatalf("provider hits: %+v", a.IdP)
	}
}
