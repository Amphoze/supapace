package gateway

import (
	"bufio"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"log"
	"math"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Bounds of the socket relay.
const (
	// A socket holds a connection of the public listeners for as long as it
	// lives, so both caps are half the listeners' (limit.go): sockets alone
	// never leave a source, or the gateway, without a connection for requests.
	maxSockets          = MaxConns / 2          // relayed sockets on the gateway
	maxSocketsPerSource = MaxConnsPerSource / 2 // per source; an IPv6 /64 is one

	relayBuf        = 8 << 10         // bytes of each direction's copy buffer
	relayCloseGrace = 2 * time.Second // for the close frame of a socket being closed
	// relayMaxMessage is the most bytes of one message, its frames together:
	// Realtime's largest payload (3,000 KiB) and its envelope.
	relayMaxMessage = 3 << 20

	closeRestart = 1012 // the close code of a socket whose project's route changed
	closePolicy  = 1008 // the close code of a socket whose session no longer allows it
)

// Durations of the relay; variables only so tests can shorten them.
var (
	relayIdle      = 120 * time.Second // a socket with no byte either way for this long is closed
	relayHandshake = 10 * time.Second  // the upstream's dial, request and 101 together
	relayWrite     = 30 * time.Second  // one write to either side
)

// socketLimits are the bounds and the identity of one relayed socket.
type socketLimits struct {
	ref       string
	host      string // the Host header sent upstream
	sockets   int    // the project's socket cap
	bytesPerS int    // bytes a second over the project's sockets together, each way
	origin    string // "": any Origin; otherwise the only Origin accepted
	// keep reports whether a newer route entry of the project (neither
	// draining nor stopped) still serves the socket; false closes it.
	keep func(p *project) bool
	// header is sent upstream beside the gateway's own request headers (an
	// allow-list its caller builds); transport dials the upstream (nil: the
	// shared services' one).
	header    http.Header
	transport *http.Transport
	// recheck, when set, is asked every recheckEvery whether the socket may
	// stay; false ends it (close 1008). until, when not zero, ends it then.
	// opened is told when the socket is switched; ended, how it ended and
	// how long it lived (client, upstream, idle, route, session_ended).
	recheck      func() bool
	recheckEvery time.Duration
	until        time.Time
	opened       func()
	ended        func(reason string, d time.Duration)
}

// sockets counts the relayed sockets; under Gateway.mu.
type sockets struct {
	node, perSource int // 0: maxSockets, maxSocketsPerSource
	total           int
	byRef           map[string]int
	bySrc           map[netip.Prefix]int
	// pace holds each ref's byte budgets: from its clients, from the
	// upstream. An entry outlives the ref's sockets, so closing them does
	// not buy a new second's worth; a new entry sweeps the map, as rates
	// does, of the entries without a socket whose budgets are whole again.
	pace      map[string]*[2]pacer
	paceSweep int // pace's size at which a new entry sweeps it next
}

// acquireSocket takes a socket of ref from src, or returns the refusal's
// status and code.
func (g *Gateway) acquireSocket(ref string, src netip.Prefix, projectCap int) (int, string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	s := &g.socks
	node, perSource := s.node, s.perSource
	if node == 0 {
		node, perSource = maxSockets, maxSocketsPerSource
	}
	switch {
	case s.byRef[ref] >= projectCap, s.bySrc[src] >= perSource:
		return http.StatusTooManyRequests, "too_many_sockets"
	case s.total >= node:
		return http.StatusServiceUnavailable, "unavailable"
	}
	if s.byRef == nil {
		s.byRef, s.bySrc, s.pace = map[string]int{}, map[netip.Prefix]int{}, map[string]*[2]pacer{}
	}
	s.total++
	s.byRef[ref]++
	s.bySrc[src]++
	if s.pace[ref] == nil {
		if len(s.pace) >= s.paceSweep {
			now := time.Now()
			for r, p := range s.pace {
				if s.byRef[r] == 0 && p[0].whole(now) && p[1].whole(now) {
					delete(s.pace, r)
				}
			}
			s.paceSweep = 2 * len(s.pace)
		}
		s.pace[ref] = new([2]pacer)
	}
	return 0, ""
}

// pace returns the byte budgets that ref's sockets share, one for each
// direction; nil when ref never had a socket.
func (g *Gateway) pace(ref string) *[2]pacer {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.socks.pace[ref]
}

func (g *Gateway) releaseSocket(ref string, src netip.Prefix) {
	g.mu.Lock()
	defer g.mu.Unlock()
	s := &g.socks
	s.total--
	if s.byRef[ref]--; s.byRef[ref] <= 0 {
		delete(s.byRef, ref)
	}
	if s.bySrc[src]--; s.bySrc[src] <= 0 {
		delete(s.bySrc, src)
	}
}

var errUpstreamRefused = errors.New("upstream did not switch to a WebSocket")

// relay serves a WebSocket upgrade: it checks the request, takes a socket
// within the caps, opens the upstream's socket at upstream (an http URL)
// with the gateway's own request, and only on its 101 takes over the
// client's connection and copies frames both ways until either side ends,
// the socket is idle, or the project's route stops carrying the service.
// Nothing of the client's request but the query in upstream and the
// WebSocket key reaches the upstream, and nothing of the upstream's answer
// but its frames reaches the client.
func (g *Gateway) relay(w http.ResponseWriter, r *http.Request, upstream string, lim socketLimits) {
	key, code := upgradeKey(r, lim.origin)
	if code != "" {
		status := http.StatusBadRequest
		if code == "origin_not_allowed" {
			status = http.StatusForbidden
		}
		fail(w, status, code)
		return
	}
	// A '#' in the client's query would end the target for a server: what
	// the gateway appended after it would not arrive.
	if strings.Contains(upstream, "#") {
		fail(w, http.StatusBadRequest, "bad_request")
		return
	}
	ap, _ := netip.ParseAddrPort(r.RemoteAddr) // unparsable: one shared zero source
	src := source(ap.Addr())
	if status, code := g.acquireSocket(lim.ref, src, lim.sockets); code != "" {
		fail(w, status, code)
		return
	}
	defer func() {
		g.releaseSocket(lim.ref, src)
		// The project's last activity is the socket's end, not its start:
		// it is idle only after a whole idle period without one.
		k := &g.wake
		k.mu.Lock()
		if k.last == nil {
			k.last = map[string]time.Time{}
		}
		k.last[lim.ref] = k.clock()
		k.mu.Unlock()
	}()
	u, err := url.Parse(upstream)
	if err != nil {
		fail(w, http.StatusBadGateway, "upstream_unavailable")
		return
	}
	up, upR, err := g.dialSocket(r.Context(), u, lim, key)
	if err != nil {
		var ne net.Error
		switch {
		case r.Context().Err() != nil:
			panic(http.ErrAbortHandler)
		case errors.As(err, &ne) && ne.Timeout():
			fail(w, http.StatusGatewayTimeout, "upstream_timeout")
		default:
			fail(w, http.StatusBadGateway, "upstream_unavailable")
		}
		log.Printf("gateway: %s: socket upstream: %v", lim.ref, err)
		return
	}
	conn, brw, err := http.NewResponseController(w).Hijack()
	if err != nil {
		up.Close()
		fail(w, http.StatusBadRequest, "upgrade_not_supported")
		return
	}
	defer conn.Close()
	defer up.Close()
	conn.SetDeadline(time.Time{}) // the server's request deadlines end here
	conn.SetWriteDeadline(time.Now().Add(relayWrite))
	if _, err := io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"+
		"Sec-WebSocket-Accept: "+acceptKey(key)+"\r\nX-Content-Type-Options: nosniff\r\nContent-Security-Policy: sandbox\r\n\r\n"); err != nil {
		return
	}
	s := &socket{up: up, done: make(chan struct{}), pace: g.pace(lim.ref)}
	s.touch()
	start := time.Now()
	if lim.opened != nil {
		lim.opened()
	}
	if lim.ended != nil {
		defer func() {
			why := "client"
			if p := s.why.Load(); p != nil {
				why = *p
			}
			lim.ended(why, time.Since(start))
		}()
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); s.pump(brw.Reader, up, true, lim.bytesPerS); s.note("client"); s.end() }()
	go func() { defer wg.Done(); s.pump(upR, conn, false, lim.bytesPerS); s.note("upstream"); s.end() }()
	s.supervise(g.table, lim)
	s.end() // a pump waiting for its turn under the rate returns
	conn.Close()
	up.Close()
	wg.Wait()
}

// upgradeKey checks a WebSocket upgrade request (RFC 6455 §4.2.1) and the
// Origin rule, and returns the client's key or the refusal's code.
func upgradeKey(r *http.Request, origin string) (key, code string) {
	ks := headerValues(r.Header, "Sec-WebSocket-Key")
	vs := headerValues(r.Header, "Sec-WebSocket-Version")
	ups := headerValues(r.Header, "Upgrade")
	switch {
	case r.ProtoMajor != 1 || r.ProtoMinor != 1 || r.Method != http.MethodGet:
		return "", "upgrade_not_supported"
	case len(ups) != 1 || !strings.EqualFold(ups[0], "websocket") || !hasToken(headerValues(r.Header, "Connection"), "upgrade"),
		len(vs) != 1 || vs[0] != "13", len(ks) != 1, r.ContentLength != 0, len(r.TransferEncoding) != 0:
		return "", "bad_request"
	}
	// 24 characters: the decoder skips line ends, the upstream request must not carry any.
	if b, err := base64.StdEncoding.DecodeString(ks[0]); err != nil || len(b) != 16 || len(ks[0]) != 24 {
		return "", "bad_request"
	}
	if origin != "" {
		if o := headerValues(r.Header, "Origin"); len(o) != 1 || o[0] != origin {
			return "", "origin_not_allowed"
		}
	}
	return ks[0], ""
}

// hasToken reports whether a comma-separated header holds token, in any case.
func hasToken(values []string, token string) bool {
	for _, v := range values {
		for _, t := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(t), token) {
				return true
			}
		}
	}
	return false
}

func acceptKey(key string) string {
	h := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	return base64.StdEncoding.EncodeToString(h[:])
}

// dialSocket opens the upstream's socket within relayHandshake: the
// request carries only the target, the Host, the upgrade and the key, and
// the answer must be a 101 that switches to a WebSocket with no extension
// or subprotocol. It returns the connection and the reader of its frames.
func (g *Gateway) dialSocket(ctx context.Context, u *url.URL, lim socketLimits, key string) (net.Conn, *bufio.Reader, error) {
	ctx, cancel := context.WithTimeout(ctx, relayHandshake)
	defer cancel()
	tr := lim.transport
	if tr == nil {
		tr = g.svcTransport
	}
	c, err := tr.DialContext(ctx, "tcp", u.Host)
	if err != nil {
		return nil, nil, err
	}
	deadline, _ := ctx.Deadline()
	c.SetDeadline(deadline)
	var extra strings.Builder
	for k, vs := range lim.header {
		for _, v := range vs {
			extra.WriteString(k + ": " + v + "\r\n")
		}
	}
	_, err = io.WriteString(c, "GET "+u.RequestURI()+" HTTP/1.1\r\nHost: "+lim.host+"\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"+
		"Sec-WebSocket-Key: "+key+"\r\nSec-WebSocket-Version: 13\r\n"+extra.String()+"\r\n")
	lr := &io.LimitedReader{R: c, N: maxUpstreamHeader}
	br := bufio.NewReaderSize(lr, 4<<10)
	var resp *http.Response
	if err == nil {
		resp, err = http.ReadResponse(br, nil)
	}
	if err == nil && (resp.StatusCode != http.StatusSwitchingProtocols ||
		!strings.EqualFold(resp.Header.Get("Upgrade"), "websocket") || !hasToken(resp.Header.Values("Connection"), "upgrade") ||
		resp.Header.Get("Sec-WebSocket-Accept") != acceptKey(key) ||
		len(resp.Header.Values("Sec-WebSocket-Extensions")) != 0 || len(resp.Header.Values("Sec-WebSocket-Protocol")) != 0) {
		err = errUpstreamRefused
	}
	if err != nil {
		c.Close()
		return nil, nil, err
	}
	lr.N = math.MaxInt64
	c.SetDeadline(time.Time{})
	return c, br, nil
}

// socket is one relayed WebSocket.
type socket struct {
	up      net.Conn
	last    atomic.Int64 // unix nanoseconds of the last byte read either way
	closing atomic.Int32 // the close code to send the client, once set
	done    chan struct{}
	once    sync.Once
	why     atomic.Pointer[string] // who or what ended the socket first
	pace    *[2]pacer              // the project's byte budgets; nil: the socket's own
}

func (s *socket) touch() { s.last.Store(time.Now().UnixNano()) }
func (s *socket) end()   { s.once.Do(func() { close(s.done) }) }

// note records why the socket ends, unless a reason is recorded already.
func (s *socket) note(why string) { s.why.CompareAndSwap(nil, &why) }

// supervise waits until a side ends the socket, the socket is idle, or a
// new route table no longer carries the project's service; in the last two
// cases it has the client sent a close frame first, within a grace.
func (s *socket) supervise(t *Table, lim socketLimits) {
	idle := time.NewTimer(relayIdle)
	defer idle.Stop()
	var recheck, expire <-chan time.Time
	if lim.recheck != nil {
		tk := time.NewTicker(lim.recheckEvery)
		defer tk.Stop()
		recheck = tk.C
	}
	if !lim.until.IsZero() {
		tm := time.NewTimer(time.Until(lim.until))
		defer tm.Stop()
		expire = tm.C
	}
	for {
		changed := t.Changed()
		if tb := t.cur.Load(); tb != nil {
			p := tb.projects[lim.ref]
			if p == nil || p.draining || p.stopped || !lim.keep(p) {
				s.closeWith(closeRestart, "route")
				return
			}
		}
		select {
		case <-s.done:
			return
		case <-changed:
		case <-recheck:
			if !lim.recheck() {
				s.closeWith(closePolicy, "session_ended")
				return
			}
		case <-expire:
			s.closeWith(closePolicy, "session_ended")
			return
		case <-idle.C:
			if left := relayIdle - time.Since(time.Unix(0, s.last.Load())); left > 0 {
				idle.Reset(left)
				continue
			}
			s.closeWith(1000, "idle")
			return
		}
	}
}

// closeWith asks the pump that writes to the client to send a close frame
// with code at the next frame boundary, and waits for the pumps a grace.
func (s *socket) closeWith(code int32, why string) {
	s.note(why)
	s.closing.Store(code)
	s.up.SetReadDeadline(time.Unix(1, 0)) // wakes the pump reading the upstream
	select {
	case <-s.done:
	case <-time.After(relayCloseGrace):
	}
}

var errFrame = errors.New("websocket frame refused")

// pump copies frames from src to dst: frames of a client must be masked and
// an upstream's must not be; no extension bit, no unknown opcode, control
// frames whole and at most 125 bytes, continuations only inside a message,
// and no message over relayMaxMessage. Each byte read waits its turn under
// bytesPerS, a budget shared by every socket of the project in the same
// direction (a second of it may come at once). It returns at the first
// error; when it writes to the client and the socket is closing at a frame
// boundary, it sends the close frame first.
func (s *socket) pump(src *bufio.Reader, dst net.Conn, masked bool, bytesPerS int) {
	buf := make([]byte, relayBuf)
	p := new(pacer)
	if s.pace != nil {
		p = &s.pace[0]
		if !masked {
			p = &s.pace[1]
		}
	}
	inMsg, msgLen := false, uint64(0)
	write := func(b []byte) error {
		dst.SetWriteDeadline(time.Now().Add(relayWrite))
		_, err := dst.Write(b)
		return err
	}
	for {
		n, err := io.ReadFull(src, buf[:2])
		if err != nil {
			if code := s.closing.Load(); code != 0 && n == 0 && !masked {
				dst.SetWriteDeadline(time.Now().Add(relayCloseGrace))
				dst.Write([]byte{0x88, 2, byte(code >> 8), byte(code)})
			}
			return
		}
		s.touch()
		b0, b1 := buf[0], buf[1]
		if b0&0x70 != 0 || (b1&0x80 != 0) != masked {
			return
		}
		op, fin := b0&0x0f, b0&0x80 != 0
		hl, plen := 2, uint64(b1&0x7f)
		switch plen {
		case 126:
			hl += 2
		case 127:
			hl += 8
		}
		if masked {
			hl += 4
		}
		if _, err := io.ReadFull(src, buf[2:hl]); err != nil {
			return
		}
		switch plen {
		case 126:
			plen = uint64(binary.BigEndian.Uint16(buf[2:4]))
		case 127:
			plen = binary.BigEndian.Uint64(buf[2:10])
		}
		switch {
		case op >= 8: // close, ping, pong
			if op > 10 || !fin || plen > 125 {
				return
			}
		case op == 0:
			if !inMsg {
				return
			}
		case op == 1 || op == 2:
			if inMsg {
				return
			}
			msgLen = 0
		default:
			return
		}
		if op < 8 {
			if msgLen += plen; plen > relayMaxMessage || msgLen > relayMaxMessage {
				return
			}
			inMsg = !fin
		}
		if !p.wait(hl, bytesPerS, s.done) || write(buf[:hl]) != nil {
			return
		}
		for left := plen; left > 0; {
			m, err := src.Read(buf[:min(uint64(len(buf)), left)])
			if m > 0 {
				s.touch()
				left -= uint64(m)
				if !p.wait(m, bytesPerS, s.done) || write(buf[:m]) != nil {
					return
				}
			}
			if err != nil {
				return
			}
		}
	}
}

// pacer spaces the reads of the sockets that share it to a rate in bytes a
// second; a second's worth may be read at once. Each read takes its place in
// turn, at most one buffer at a time, so no socket waits behind more than
// one buffer of each other socket.
type pacer struct {
	mu   sync.Mutex
	next time.Time
}

// wait blocks until n more bytes are within bytesPerS, or done is closed
// (false).
func (p *pacer) wait(n, bytesPerS int, done <-chan struct{}) bool {
	now := time.Now()
	p.mu.Lock()
	if p.next.Before(now) {
		p.next = now
	}
	p.next = p.next.Add(time.Duration(float64(n) / float64(bytesPerS) * float64(time.Second)))
	d := p.next.Sub(now) - time.Second
	p.mu.Unlock()
	if d <= 0 {
		return true
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-done:
		return false
	}
}

// whole reports whether the budget is back to its full second.
func (p *pacer) whole(now time.Time) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return !p.next.After(now)
}
