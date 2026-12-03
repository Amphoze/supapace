package main

import (
	"context"
	"encoding/pem"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/jwtx"
	"github.com/Amphoze/supapace/internal/tokenep"
)

// The stand-in's token endpoint and the daemon's client of one agree on the
// wire: over TLS, the client the node uses redeems the stand-in's code as a
// public client and with a secret, and the stand-in's refusals reach it as
// refusals. (The suite's code-flow run rests on this pair.)
func TestIssuerStub_TheDaemonsClientRedeemsItsCodes(t *testing.T) {
	for _, secret := range []string{"", "s3cret/+ value&more"} {
		s, keys := tIssuerStub(t)
		s.secret = secret
		srv := httptest.NewTLSServer(s)
		ca := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}))
		req := func(code, verifier string) tokenep.Request {
			return tokenep.Request{URL: srv.URL + "/token", ClientID: tClient, ClientSecret: secret, RedirectURI: tRedirect,
				Code: code, Verifier: verifier, CAPEM: ca}
		}
		_, code := tCode(t, s, "c1._.AAECAwQFBgc.0.Lw", "n-1")
		tok, err := tokenep.Exchange(context.Background(), req(code, tVerifier))
		if err != nil {
			t.Fatalf("secret %v: %v", secret != "", err)
		}
		if c, err := jwtx.VerifyID(tok, keys, jwtx.IDCheck{Issuer: tIss, ClientID: tClient, Nonce: "n-1"}, time.Now()); err != nil || c.Sub != "user-1" {
			t.Fatalf("secret %v: the redeemed token: %+v, %v", secret != "", c, err)
		}
		// The code again, and a fresh code with another verifier: refusals.
		if _, err := tokenep.Exchange(context.Background(), req(code, tVerifier)); !errors.Is(err, tokenep.ErrRefused) {
			t.Errorf("secret %v, the code again: %v", secret != "", err)
		}
		_, code = tCode(t, s, "c1._.AAECAwQFBgc.0.Lw", "n-1")
		if _, err := tokenep.Exchange(context.Background(), req(code, strings.Repeat("x", 43))); !errors.Is(err, tokenep.ErrRefused) {
			t.Errorf("secret %v, another verifier: %v", secret != "", err)
		}
		// A client that authenticates the other way is refused too.
		_, code = tCode(t, s, "c1._.AAECAwQFBgc.0.Lw", "n-1")
		wrong := req(code, tVerifier)
		if wrong.ClientSecret = "another"; secret != "" {
			wrong.ClientSecret = ""
		}
		if _, err := tokenep.Exchange(context.Background(), wrong); !errors.Is(err, tokenep.ErrRefused) {
			t.Errorf("secret %v, the other client authentication: %v", secret != "", err)
		}
		srv.Close()
	}
}
