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

	"github.com/Amphoze/supapace/internal/gateway"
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

// The functions network's listener takes its connections from the public
// listeners' limiter (a runtime cannot hold more than any other source), and
// both public listeners refuse what is sent to that address. Control: the
// functions listener accepts within the cap; a public listener on another
// address does too.
func TestWithEdge_BehindTheLimiterAndRefusedOnThePublicListeners(t *testing.T) {
	lim := gateway.NewLimiter(1, 1)
	tlsLn, plainLn, err := listeners(lim, "127.0.0.1:0", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := withEdge(lim, tlsLn, plainLn, "::1", 0); err == nil {
		t.Error("an address that is not IPv4 taken")
	}
	tlsLn, plainLn, edgeLn, err := withEdge(lim, tlsLn, plainLn, "127.0.0.1", 0)
	if err != nil {
		t.Fatal(err)
	}
	other := listen(t) // not on the limiter, not the functions address's wrapper
	accepted := map[net.Listener]chan net.Conn{}
	for _, ln := range []net.Listener{tlsLn, plainLn, edgeLn, notTo(other, netip.MustParseAddr("127.0.0.2"))} {
		ch := make(chan net.Conn, 4)
		accepted[ln] = ch
		t.Cleanup(func() { ln.Close() })
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				ch <- c
			}
		}()
	}
	// served dials ln; it waits long for a connection that should be accepted
	// (a loaded machine) and briefly for one that should not.
	served := func(ln net.Listener, want bool) net.Conn {
		t.Helper()
		wait := 300 * time.Millisecond
		if want {
			wait = 10 * time.Second
		}
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		select {
		case s := <-accepted[ln]:
			return s
		case <-time.After(wait):
			return nil
		}
	}
	held := served(edgeLn, true)
	if held == nil {
		t.Fatal("control: the functions listener refused within the cap")
	}
	if served(edgeLn, false) != nil {
		t.Error("the functions listener accepted past the limiter's cap")
	}
	held.Close()
	for name, ln := range map[string]net.Listener{"HTTPS": tlsLn, "plain": plainLn} {
		if served(ln, false) != nil {
			t.Errorf("the %s listener served a connection made to the functions address", name)
		}
	}
	for ln := range accepted {
		if ln != tlsLn && ln != plainLn && ln != edgeLn && served(ln, true) == nil {
			t.Error("control: a listener wrapped for another address refused")
		}
	}
}
