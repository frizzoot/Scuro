package router

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"net/netip"
	"testing"
)

func TestSwapRefusesPlaintextInternet(t *testing.T) {
	h := newSwap(t)
	h.r.DialTCP = func(context.Context, netip.AddrPort) (net.Conn, error) {
		return net.Dial("tcp", h.plainSrv.Listener.Addr().String())
	}
	c, code := h.open(t, "example.com", 443)
	if code != "ok" {
		t.Fatal(code)
	}
	resp := send(t, c, bufio.NewReader(c), fmt.Sprintf("GET / HTTP/1.1\r\nHost: example.com\r\nAuthorization: %s\r\nConnection: close\r\n\r\n", h.vm.Placeholders()[0]))
	defer resp.Body.Close()
	if resp.StatusCode != 403 || h.hits.Load() != 0 {
		t.Fatalf("plaintext swap reached the upstream: status=%d hits=%d", resp.StatusCode, h.hits.Load())
	}
}
