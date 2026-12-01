package agent

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/Amphoze/supapace/internal/nsdial"
	"github.com/Amphoze/supapace/internal/pgsock"
	"github.com/Amphoze/supapace/internal/svccfg"
)

// RuntimeHealthy is the wake's probe of s's runtime: one GET of the main's
// health, with the header secret of s's generation, from inside the
// runtime's own network namespace to its address (the runtime is found by
// its labels), within 2 s; a 200 is nil. The answer decides this project's
// wake alone.
func (a *Agent) RuntimeHealthy(ctx context.Context, s Spec) error {
	if err := a.fnSpec(s); err != nil {
		return err
	}
	key, err := a.fnKey()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	target := func(ctx context.Context) (nsdial.Target, error) {
		cs, err := dockerListContainers(ctx, labelRef+"="+s.Ref)
		if err != nil {
			return nsdial.Target{}, err
		}
		for _, c := range cs {
			if c.Labels[labelRole] == fnRole && c.Running && c.Pid > 1 {
				return nsdial.TargetOf(c.Pid)
			}
		}
		return nsdial.Target{}, fmt.Errorf("agent: the runtime of %s is not running", s.Ref)
	}
	t, err := target(ctx)
	if err != nil {
		return err
	}
	conn, err := nsdial.DialTCP(ctx, t, target, netip.AddrPortFrom(svccfg.RuntimeAddr(a.cfg, s.SubnetIndex), uint16(svccfg.RuntimePort)))
	if err != nil {
		return err
	}
	defer conn.Close()
	if d, ok := ctx.Deadline(); ok {
		conn.SetDeadline(d)
	}
	req := "GET /_internal/health HTTP/1.1\r\nHost: " + s.Ref + "\r\nx-supapace-fn: " +
		svccfg.FnHeader(key, s.Ref, s.Functions.EnvGen) + "\r\nConnection: close\r\n\r\n"
	if _, err := io.WriteString(conn, req); err != nil {
		return err
	}
	line, err := bufio.NewReader(io.LimitReader(conn, 256)).ReadString('\n')
	if err != nil {
		return fmt.Errorf("agent: health of the runtime of %s: %w", s.Ref, err)
	}
	if !strings.HasPrefix(line, "HTTP/1.1 "+strconv.Itoa(200)+" ") {
		return fmt.Errorf("agent: health of the runtime of %s: %q", s.Ref, pgsock.Sanitize(line, 128))
	}
	return nil
}
