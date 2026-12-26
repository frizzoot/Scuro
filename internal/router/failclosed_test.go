package router

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"scuro/internal/proto"
)

// These tests pin the router's behaviour when something fails or is missing:
// every case must end in a refusal, never in a connection the policy did not
// clearly allow. See docs/security.md.

type emptyResolver struct{}

func (emptyResolver) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return nil, nil
}

func (h *harness) noDials(t *testing.T) {
	t.Helper()
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.dialed) != 0 {
		t.Errorf("router dialed %v after a failure", h.dialed)
	}
}

func TestResolverErrorRefuses(t *testing.T) {
	h := newHarness(t)
	// Allowed by policy, but the resolver has no answer (nxdomain).
	got := h.do(t, "agent", proto.ConnectRequest{Host: "x.cdn.example.net", Port: 443})
	if got != proto.CodeResolveFailed {
		t.Fatalf("got %s, want %s", got, proto.CodeResolveFailed)
	}
	h.noDials(t)
}

func TestResolverEmptyAnswerRefuses(t *testing.T) {
	h := newHarness(t)
	h.r.Resolver = emptyResolver{}
	got := h.do(t, "agent", proto.ConnectRequest{Host: "api.example.com", Port: 443})
	if got != proto.CodeResolveFailed {
		t.Fatalf("got %s, want %s", got, proto.CodeResolveFailed)
	}
	h.noDials(t)
}

func TestDialFailureRefuses(t *testing.T) {
	h := newHarness(t)
	h.r.DialTCP = func(context.Context, netip.AddrPort) (net.Conn, error) { return nil, errors.New("boom") }
	got := h.do(t, "agent", proto.ConnectRequest{Host: "api.example.com", Port: 443})
	if got != proto.CodeConnectFailed {
		t.Fatalf("got %s, want %s", got, proto.CodeConnectFailed)
	}
}

func TestVMRoutingUnavailableRefuses(t *testing.T) {
	h := newHarness(t)
	h.r.DialVM = nil
	if got := h.do(t, "agent", proto.ConnectRequest{VM: "gpu", Port: 8000}); got != proto.CodeConnectFailed {
		t.Fatalf("no DialVM: got %s, want %s", got, proto.CodeConnectFailed)
	}
	h.r.DialVM = func(context.Context, uint32) (net.Conn, error) { return nil, errors.New("no such cid") }
	if got := h.do(t, "agent", proto.ConnectRequest{VM: "gpu", Port: 8000}); got != proto.CodeConnectFailed {
		t.Fatalf("DialVM error: got %s, want %s", got, proto.CodeConnectFailed)
	}
}

// A secure VM whose agent has not enrolled a key cannot be reached by another
// VM or by the host: there is no key to check the far end against.
func TestUnenrolledSecureTargetRefuses(t *testing.T) {
	h := newHarness(t)
	h.vms["gpu"].Secure = true
	h.r.ID = nil
	if got := h.do(t, "agent", proto.ConnectRequest{VM: "gpu", Port: 8000}); got != proto.CodeConnectFailed {
		t.Fatalf("vm to vm: got %s, want %s", got, proto.CodeConnectFailed)
	}
	if code, _, _ := h.r.dialFromHost("gpu", 8000); code == proto.CodeOK {
		t.Fatal("host forward reached an unenrolled secure VM")
	}
}

// A secure VM that has not enrolled gets no service at all on the connect
// port, not even a plaintext one.
func TestUnenrolledSecureVMGetsNothing(t *testing.T) {
	h := newHarness(t)
	h.vms["agent"].Secure = true
	h.r.ID = nil
	h.r.RequestTimeout = 200 * time.Millisecond
	guest, host := net.Pipe()
	defer guest.Close()
	go h.r.accept(host, h.vms["agent"])
	go proto.Write(guest, proto.TypeConnectRequest, proto.ConnectRequest{Host: "api.example.com", Port: 443})
	guest.SetReadDeadline(time.Now().Add(3 * time.Second))
	var buf [1]byte
	if n, err := guest.Read(buf[:]); n != 0 || !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("read %d bytes, err %v; want the stream closed", n, err)
	}
	h.noDials(t)
}

// Serve drops connections whose peer CID it cannot determine or does not know.
func TestServeDropsUnknownPeers(t *testing.T) {
	h := newHarness(t)
	for name, peer := range map[string]PeerCID{
		"cid unreadable": func(net.Conn) (uint32, bool) { return 3, false }, // a known CID, but not trustworthy
		"cid unknown":    func(net.Conn) (uint32, bool) { return 99, true },
	} {
		peer := peer
		t.Run(name, func(t *testing.T) {
			ll, _ := net.Listen("tcp", "127.0.0.1:0")
			defer ll.Close()
			go h.r.Serve(ll, peer)
			c, err := net.Dial("tcp", ll.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			proto.Write(c, proto.TypeConnectRequest, proto.ConnectRequest{Host: "api.example.com", Port: 443})
			c.SetReadDeadline(time.Now().Add(3 * time.Second))
			if _, err := c.Read(make([]byte, 1)); err == nil || errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("connection was not closed: %v", err)
			}
		})
	}
	h.noDials(t)
}

// A tracked stream whose destination VM has gone is not "allowed now".
func TestStreamWithNoDestinationIsNotAllowed(t *testing.T) {
	h := newHarness(t)
	agent := h.vms["agent"]
	for name, s := range map[string]*stream{
		"zero value":           {},
		"vm destination gone":  {from: agent, port: 8000},
		"host forward, no vm":  {port: 8000},
		"empty name":           {from: agent, port: 443},
		"vm route but no rule": {from: agent, to: h.vms["gpu"], port: 1},
	} {
		if s.allowedNow() {
			t.Errorf("%s: allowedNow is true", name)
		}
	}
}
