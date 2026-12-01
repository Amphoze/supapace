package main

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"testing"
	"time"
)

// A listener wrapped by notTo closes, unanswered, a connection made to the
// functions network's address; control: one made to another of its
// addresses is accepted.
func TestNotTo_EdgeAddressRefusedOnOtherListeners(t *testing.T) {
	for _, c := range []struct {
		ip     string
		served bool
	}{{"127.0.0.1", false}, {"127.0.0.2", true}} {
		ln := notTo(listen(t), netip.MustParseAddr(c.ip))
		accepted := make(chan struct{}, 1)
		go func() {
			if conn, err := ln.Accept(); err == nil {
				accepted <- struct{}{}
				conn.Close()
			}
		}()
		conn, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		_, rerr := conn.Read(make([]byte, 1)) // closed by the wrapper, or by the acceptor
		select {
		case <-accepted:
			if !c.served {
				t.Errorf("%s: accepted", c.ip)
			}
		case <-time.After(time.Second):
			if c.served {
				t.Errorf("%s: not accepted (%v)", c.ip, rerr)
			}
		}
		conn.Close()
		ln.Close()
	}
}

// The functions network's listener serves the project API alone: a studio
// host asked there is 404 under the projects' certificate, never the
// dashboard and never the studio pair. Control: the public listener serves
// the same request with the studio pair.
func TestRun_EdgeListenerServesNoStudioHost(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	g, c, err := start(ctx, gatewayDir(t))
	if err != nil {
		t.Fatal(err)
	}
	tlsLn, plainLn, edgeLn := listen(t), listen(t), listen(t)
	done := make(chan error, 1)
	go func() { done <- run(ctx, func() {}, time.Second, g, c, tlsLn, plainLn, edgeLn) }()
	defer func() { cancel(); <-done }()
	get := func(ln net.Listener) (int, []string) {
		t.Helper()
		hc := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true, ServerName: tStudio}}, // the test's own pairs
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		defer hc.CloseIdleConnections()
		req, _ := http.NewRequest("GET", "https://"+ln.Addr().String()+"/", nil)
		req.Host = tStudio
		resp, err := hc.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode, resp.TLS.PeerCertificates[0].DNSNames
	}
	if code, names := get(edgeLn); code != 404 || !slices.Equal(names, []string{"*.sp.test"}) {
		t.Errorf("studio host on the functions listener: %d under the pair of %v", code, names)
	}
	if code, names := get(tlsLn); code == 404 || !slices.Contains(names, tStudio) {
		t.Errorf("control: studio host on the public listener: %d under the pair of %v", code, names)
	}
}
