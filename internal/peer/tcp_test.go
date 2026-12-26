package peer

import (
	"context"
	"net"
	"strings"
	"sync"
	"testing"
)

// Paired hosts are reached over ssh in production. These helpers run the same
// link over loopback TCP so the protocol tests need no ssh.

func init() {
	real := openCarrier
	openCarrier = func(ctx context.Context, p Peer) (net.Conn, error) {
		if strings.HasPrefix(p.Address, SSHScheme) {
			return real(ctx, p)
		}
		d := net.Dialer{Timeout: handshakeTimeout}
		return d.DialContext(ctx, "tcp", p.Address)
	}
	productionCarrier = real
}

// productionCarrier is the carrier without the test's TCP fallback.
var productionCarrier func(ctx context.Context, p Peer) (net.Conn, error)

// Serve answers paired peers on ln until ctx ends. Unknown keys fail the TLS
// handshake and get no reply. handle may be nil, which refuses every connect
// request.
func Serve(ctx context.Context, ln net.Listener, id *Identity, dir, host string, logf func(string, ...any), handle Handler) error {
	cfg := pinnedServer(id, dir)
	go func() { <-ctx.Done(); ln.Close() }()
	sem := make(chan struct{}, maxConns)
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		select {
		case sem <- struct{}{}:
		default:
			c.Close() // over the limit: drop, no reply
			continue
		}
		wg.Add(1)
		go func() {
			defer func() { <-sem; wg.Done(); c.Close() }()
			serveOne(ctx, c, cfg, dir, host, logf, handle)
		}()
	}
}

// Dial connects to a host that is listening for pairing and runs the exchange.
func Dial(ctx context.Context, addr string, me Ends, code, host string, port int, confirm func(Info) bool) (Info, error) {
	d := net.Dialer{Timeout: handshakeTimeout}
	c, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return Info{}, err
	}
	return DialConn(ctx, c, handshakeTimeout, me, code, host, port, confirm)
}

func TestTCPPeerIsRefusedWithAWayOut(t *testing.T) {
	for _, addr := range []string{"10.0.0.2:7747", ""} {
		_, err := productionCarrier(context.Background(), Peer{Name: "lab", Address: addr})
		if err == nil || !strings.Contains(err.Error(), "scuro peer via lab ssh://USER@HOST") {
			t.Errorf("address %q: %v", addr, err)
		}
	}
}
