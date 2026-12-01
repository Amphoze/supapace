//go:build reach

package reach

import (
	"bufio"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"testing"
	"time"
)

// wsConn is a WebSocket opened through the gateway (wsDial).
type wsConn struct {
	rw io.ReadWriteCloser
	br *bufio.Reader
}

// wsDial sends a WebSocket upgrade for target (path and query) to the
// gateway for p, with the extra headers h, and returns the response; on a
// 101 also the socket, closed when the test ends.
func wsDial(t testing.TB, p Project, target string, h http.Header) (*http.Response, *wsConn) {
	t.Helper()
	conf, dst := gatewayTLS(t, p)
	// No client timeout: a client with one wraps the body, which then is not
	// writable; the transport's own bounds stand in for it.
	tr := &http.Transport{TLSClientConfig: conf, DisableKeepAlives: true, DialContext: dialer(netip.Addr{}).DialContext,
		TLSHandshakeTimeout: 10 * time.Second, ResponseHeaderTimeout: httpTimeout}
	defer tr.CloseIdleConnections()
	key := make([]byte, 16)
	rand.Read(key)
	hh := http.Header{"Upgrade": {"websocket"}, "Connection": {"Upgrade"}, "Sec-Websocket-Version": {"13"},
		"Sec-Websocket-Key": {base64.StdEncoding.EncodeToString(key)}}
	for k, v := range h {
		hh[k] = v
	}
	req := newRequest(t, conf.ServerName, "GET", target, hh, nil)
	req.URL.Host = dst.String()
	resp, err := tr.RoundTrip(req)
	if err != nil {
		t.Fatalf("upgrade %s on %s: %s", pathOnly(target), p.Ref, errText(err))
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		buffer(resp)
		return resp, nil
	}
	rw, ok := resp.Body.(io.ReadWriteCloser)
	if !ok {
		t.Fatal("a 101 without a writable body")
	}
	t.Cleanup(func() { rw.Close() })
	return resp, &wsConn{rw: rw, br: bufio.NewReader(rw)}
}

// Send writes one masked text frame.
func (c *wsConn) Send(text string) error {
	p := []byte(text)
	h := []byte{0x81, 0x80}
	switch n := len(p); {
	case n < 126:
		h[1] |= byte(n)
	case n < 1<<16:
		h[1] |= 126
		h = binary.BigEndian.AppendUint16(h, uint16(n))
	default:
		h[1] |= 127
		h = binary.BigEndian.AppendUint64(h, uint64(n))
	}
	mask := make([]byte, 4)
	rand.Read(mask)
	h = append(h, mask...)
	for i := range p {
		p[i] ^= mask[i%4]
	}
	_, err := c.rw.Write(append(h, p...))
	return err
}

var errWSTimeout = errors.New("websocket: no frame in time")

// Recv returns the next frame's opcode and payload; after timeout the
// socket is closed and errWSTimeout returned.
func (c *wsConn) Recv(timeout time.Duration) (op byte, payload []byte, err error) {
	t := time.AfterFunc(timeout, func() { c.rw.Close() })
	defer func() {
		if !t.Stop() && err != nil {
			err = errWSTimeout
		}
	}()
	var h [2]byte
	if _, err = io.ReadFull(c.br, h[:]); err != nil {
		return 0, nil, err
	}
	n := uint64(h[1] & 0x7f)
	switch n {
	case 126:
		var b [2]byte
		_, err = io.ReadFull(c.br, b[:])
		n = uint64(binary.BigEndian.Uint16(b[:]))
	case 127:
		var b [8]byte
		_, err = io.ReadFull(c.br, b[:])
		n = binary.BigEndian.Uint64(b[:])
	}
	if err != nil {
		return 0, nil, err
	}
	if h[1]&0x80 != 0 || n > 8<<20 {
		return 0, nil, errors.New("websocket: a masked or oversized frame from the gateway")
	}
	payload = make([]byte, n)
	_, err = io.ReadFull(c.br, payload)
	return h[0] & 0x0f, payload, err
}
