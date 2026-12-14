// Command gateway is the node's public entry point: HTTPS on :8443, a
// redirect to HTTPS on :8080, routes and TLS files read from
// /etc/supapace/gateway (mounted read-only). With -edge ADDR it also serves
// the project API, and nothing else, on ADDR:443 for the function runtimes
// on the functions network, and closes connections to ADDR on the other two
// listeners. SIGTERM or SIGINT stops it
// gracefully: requests in flight get up to 10 s, then it exits 0. A second
// signal during that grace ends the process at once.
package main

import (
	"context"
	"crypto/tls"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/Amphoze/supapace/internal/gateway"
	"github.com/Amphoze/supapace/internal/wakesock"
)

const dir = "/etc/supapace/gateway"

// wakeSocket is the daemon's wake socket, mounted when the node has one.
const wakeSocket = "/run/wake/" + wakesock.SocketName

func main() {
	log.SetFlags(log.LstdFlags | log.LUTC)
	edge := flag.String("edge", "", "the gateway's address on the functions network")
	platform := flag.String("platform", "", "the gateway's address on the platform network")
	studio := flag.String("studio", "", "Studio's address, the one source the platform address serves")
	flag.Parse()
	g, c, err := start(context.Background(), dir)
	if err != nil {
		log.Fatalf("gateway: tls: %v", err)
	}
	if *platform != "" {
		p, s, err := platformAddrs(*platform, *studio)
		if err != nil {
			log.Fatalf("gateway: %v", err)
		}
		g.SetPlatform(p, s)
	}
	lim := gateway.NewLimiter(gateway.MaxConns, gateway.MaxConnsPerSource)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	tlsLn, plainLn, err := listeners(lim, ":8443", ":8080")
	if err != nil {
		log.Fatalf("gateway: %v", err)
	}
	var edgeLns []net.Listener
	if *edge != "" {
		var ln net.Listener
		if tlsLn, plainLn, ln, err = withEdge(lim, tlsLn, plainLn, *edge, 443); err != nil {
			log.Fatalf("gateway: %v", err)
		}
		edgeLns = append(edgeLns, ln)
	}
	if err := run(ctx, stop, 10*time.Second, g, c, tlsLn, plainLn, edgeLns...); err != nil {
		log.Fatalf("gateway: %v", err)
	}
}

// start reads the gateway directory: the first TLS pair (an error, on which
// the process exits), the route table and, with dash/domain, the dashboard's
// files, which never stop the gateway. Both tables are watched until ctx ends.
func start(ctx context.Context, dir string) (*gateway.Gateway, tls.Certificate, error) {
	// ponytail: the certificates are read once; a renewed one takes a container restart.
	c, err := tls.LoadX509KeyPair(filepath.Join(dir, "tls", "cert.pem"), filepath.Join(dir, "tls", "key.pem"))
	if err != nil {
		return nil, c, err
	}
	tbl := gateway.NewTable(filepath.Join(dir, "routes.json"))
	if err := tbl.Reload(); err != nil {
		log.Printf("gateway: no route table yet (503 until one is read): %v", err)
	}
	go tbl.Watch(ctx, time.Second)
	g := gateway.New(tbl)
	wake := wakesock.NewClient(wakeSocket)
	g.SetWake(wake) // without the socket file nothing is sent
	g.SetFunctionsKeyFile(filepath.Join(dir, "fn", "key"))
	go g.ReportIdle(ctx)
	if d := gateway.LoadDashboard(dir); d != nil {
		if err := d.Reload(); err != nil {
			log.Printf("gateway: no dashboard table yet (503 until one is read): %v", err)
		}
		d.SetLogOutSink(wake) // the daemon records log-outs; set before Watch, which sends pending ones again
		go d.Watch(ctx, time.Second)
		d.SetCodeExchange(wake) // the code flow's token endpoint is the daemon's to call
		d.SetMemberChange(wake) // an admin's member change is the daemon's to make
		d.SetSeen(wake)         // each sign-in with an e-mail is reported to the daemon
		g.SetDashboard(d)
	}
	return g, c, nil
}

// platformAddrs reads -platform (an IPv4 address) and -studio (one, or empty:
// the platform address then serves nothing).
func platformAddrs(platform, studio string) (p, s netip.Addr, err error) {
	if p, err = netip.ParseAddr(platform); err != nil || !p.Is4() {
		return p, s, fmt.Errorf("-platform %q is not an IPv4 address", platform)
	}
	if studio != "" {
		if s, err = netip.ParseAddr(studio); err != nil || !s.Is4() {
			return p, s, fmt.Errorf("-studio %q is not an IPv4 address", studio)
		}
	}
	return p, s, nil
}

// listeners opens the HTTPS and the plain listener, both behind lim.
func listeners(lim *gateway.Limiter, tlsAddr, plainAddr string) (tlsLn, plainLn net.Listener, err error) {
	if tlsLn, err = net.Listen("tcp", tlsAddr); err != nil {
		return nil, nil, err
	}
	if plainLn, err = net.Listen("tcp", plainAddr); err != nil {
		tlsLn.Close()
		return nil, nil, err
	}
	return lim.Listen(tlsLn), lim.Listen(plainLn), nil
}

// run serves h over TLS on tlsLn and the HTTPS redirect on plainLn until ctx
// is done, and the project API alone over TLS on each of edgeLns. It then
// calls stop at once, so a second signal ends the process, and gives the
// requests in flight up to grace. When a server fails, all are closed and
// its error is returned.
func run(ctx context.Context, stop func(), grace time.Duration, h http.Handler, c tls.Certificate,
	tlsLn, plainLn net.Listener, edgeLns ...net.Listener) error {
	https := gateway.NewServer(h)
	https.TLSConfig.Certificates = []tls.Certificate{c}
	api := h
	if g, ok := h.(*gateway.Gateway); ok {
		https.TLSConfig.GetCertificate = g.Certificate // the studio pair by server name
		api = g.ProjectAPI()
	}
	plain := gateway.NewServer(gateway.Redirect())
	edge := gateway.NewServer(api)
	edge.TLSConfig.Certificates = []tls.Certificate{c}
	errc := make(chan error, 2+len(edgeLns))
	go func() { errc <- https.ServeTLS(tlsLn, "", "") }()
	go func() { errc <- plain.Serve(plainLn) }()
	for _, ln := range edgeLns {
		go func() { errc <- edge.ServeTLS(ln, "", "") }()
	}
	select {
	case err := <-errc:
		https.Close() // one server failed: the others stop too
		plain.Close()
		edge.Close()
		return err
	case <-ctx.Done():
	}
	stop()
	if err := gateway.Shutdown(grace, https, plain, edge); err != nil {
		log.Printf("gateway: shutdown: %v", err)
	}
	return nil
}

// withEdge opens the functions network's listener on addr:port behind lim —
// a runtime is one source among the others, under the same caps — and makes
// both public listeners refuse the connections made to addr.
func withEdge(lim *gateway.Limiter, tlsLn, plainLn net.Listener, addr string, port uint16) (tls, plain, edge net.Listener, err error) {
	ip, perr := netip.ParseAddr(addr)
	if perr != nil || !ip.Is4() {
		return nil, nil, nil, fmt.Errorf("-edge %q is not an IPv4 address", addr)
	}
	ln, err := net.Listen("tcp", netip.AddrPortFrom(ip, port).String())
	if err != nil {
		return nil, nil, nil, err
	}
	return notTo(tlsLn, ip), notTo(plainLn, ip), lim.Listen(ln), nil
}

// notTo closes, unanswered, every connection ln accepts whose local address
// is ip: the functions network reaches the project API on ip:443 alone.
func notTo(ln net.Listener, ip netip.Addr) net.Listener { return refuseLocal{ln, ip} }

type refuseLocal struct {
	net.Listener
	ip netip.Addr
}

func (r refuseLocal) Accept() (net.Conn, error) {
	for {
		c, err := r.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if ap, perr := netip.ParseAddrPort(c.LocalAddr().String()); perr == nil && ap.Addr().Unmap() == r.ip {
			c.Close()
			continue
		}
		return c, nil
	}
}
