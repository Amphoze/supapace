// Command sp-outside is the pooler lab's outside helper (package outside):
// it runs as the command of the client container, never in an image.
package main

import (
	"context"
	"flag"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Amphoze/supapace/test/harness/outside"
)

func main() {
	listen := flag.String("listen", "", "the client's first lab address")
	second := flag.String("source2", "", "the client's second lab address")
	node := flag.String("node", "", "the node's lab address")
	tokenFile := flag.String("token-file", "", "the lab's token")
	flag.Parse()
	a1, e1 := netip.ParseAddr(*listen)
	a2, e2 := netip.ParseAddr(*second)
	n, e3 := netip.ParseAddr(*node)
	tok, e4 := os.ReadFile(*tokenFile)
	if e1 != nil || e2 != nil || e3 != nil || e4 != nil || len(strings.TrimSpace(string(tok))) < 32 {
		fmt.Fprintln(os.Stderr, "usage: sp-outside --listen ADDR --source2 ADDR --node ADDR --token-file FILE")
		os.Exit(2)
	}
	s := &outside.Server{Node: n, Sources: [2]netip.Addr{a1, a2}, Token: []byte(strings.TrimSpace(string(tok)))}
	ln, err := net.Listen("tcp4", net.JoinHostPort(a1.String(), strconv.Itoa(outside.ArrivalsPort)))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	go s.Arrivals(ln)
	srv := &http.Server{Addr: net.JoinHostPort(a1.String(), strconv.Itoa(outside.Port)), Handler: s.Handler(),
		ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 8 << 10,
		BaseContext: func(net.Listener) context.Context { return context.Background() }}
	fmt.Fprintln(os.Stderr, srv.ListenAndServe())
	os.Exit(1)
}
