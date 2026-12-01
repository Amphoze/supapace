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
	flag.Parse()
	g, c, err := start(context.Background(), dir)
	if err != nil {
		log.Fatalf("gateway: tls: %v", err)
	}
	lim := gateway.NewLimiter(gateway.MaxConns, gateway.MaxConnsPerSource)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	tlsLn, plainLn, err := listeners(lim, ":8443", ":8080")
	if err != nil {
		log.Fatalf("gateway: %v", err)
	}
	var edgeLns []net.Listener
	if *edge != "" {
		ip, err := netip.ParseAddr(*edge)
		if err != nil || !ip.Is4() {
			log.Fatalf("gateway: -edge %q is not an IPv4 address", *edge)
		}
		tlsLn, plainLn = notTo(tlsLn, ip), notTo(plainLn, ip)
		ln, err := net.Listen("tcp", netip.AddrPortFrom(ip, 443).String())
		if err != nil {
			log.Fatalf("gateway: %v", err)
		}
		edgeLns = append(edgeLns, lim.Listen(ln))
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
	g.SetWake(wakesock.NewClient(wakeSocket)) // without the socket file nothing is sent
	g.SetFunctionsKeyFile(filepath.Join(dir, "fn", "key"))
	go g.ReportIdle(ctx)
	if d := gateway.LoadDashboard(dir); d != nil {
		if err := d.Reload(); err != nil {
			log.Printf("gateway: no dashboard table yet (503 until one is read): %v", err)
		}
		go d.Watch(ctx, time.Second)
		g.SetDashboard(d)
	}
	return g, c, nil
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
