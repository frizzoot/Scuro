package router

import (
	"context"
	"net"
	"testing"

	"scuro/internal/agent"
	"scuro/internal/vsock"
)

// TestShutdownReachesAgent runs the real agent inbound handler: the router's
// request is answered, and an unknown VM is refused.
func TestShutdownReachesAgent(t *testing.T) {
	h := newHarness(t)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go agent.ServeInbound(l, func(net.Conn) uint32 { return vsock.CIDHost }, nil, nil, nil)
	h.r.DialVM = func(ctx context.Context, cid uint32) (net.Conn, error) {
		return net.Dial("tcp", l.Addr().String())
	}
	if err := h.r.Shutdown("agent"); err != nil {
		t.Fatal(err)
	}
	if err := h.r.Shutdown("ghost"); err == nil {
		t.Fatal("unknown VM accepted")
	}
}

// An agent that does not know the request (an older image) closes the
// stream; Shutdown must say so rather than hang.
func TestShutdownOldAgent(t *testing.T) {
	h := newHarness(t)
	h.r.DialVM = func(ctx context.Context, cid uint32) (net.Conn, error) {
		a, b := net.Pipe()
		go func() { buf := make([]byte, 512); b.Read(buf); b.Close() }()
		return a, nil
	}
	if err := h.r.Shutdown("agent"); err == nil {
		t.Fatal("no error from an agent that closed the stream")
	}
}
