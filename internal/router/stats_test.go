package router

import (
	"context"
	"net"
	"testing"

	"scuro/internal/agent"
	"scuro/internal/proto"
	"scuro/internal/vsock"
)

// The real agent handler answers the router's request, and an unknown VM is
// refused.
func TestStatsReachesAgent(t *testing.T) {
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
	st, err := h.r.Stats("agent")
	if err != nil {
		t.Fatal(err)
	}
	if st.MemTotalMiB <= 0 || st.CPUPercent < 0 || st.CPUPercent > 100 || st.AgentBuild == nil || st.AgentBuild.Validate() != nil {
		t.Fatalf("implausible stats: %+v", st)
	}
	if _, err := h.r.Stats("ghost"); err == nil {
		t.Fatal("unknown VM accepted")
	}
}

func TestStatsClosedStream(t *testing.T) {
	h := newHarness(t)
	h.r.DialVM = func(ctx context.Context, cid uint32) (net.Conn, error) {
		a, b := net.Pipe()
		go func() { buf := make([]byte, 512); b.Read(buf); b.Close() }()
		return a, nil
	}
	if _, err := h.r.Stats("agent"); err == nil {
		t.Fatal("closed stream reported as healthy")
	}
}

func TestStatsRejectsMissingOrMalformedIdentity(t *testing.T) {
	for _, version := range []string{"", "v1.0.0\x1b[31m"} {
		h := newHarness(t)
		h.r.DialVM = func(ctx context.Context, cid uint32) (net.Conn, error) {
			a, b := net.Pipe()
			go func() {
				defer b.Close()
				var req proto.InboundHeader
				proto.Read(b, proto.TypeInboundHeader, &req)
				rep := proto.StatsReply{MemTotalMiB: 256}
				rep.Build.Version = version
				proto.Write(b, proto.TypeStatsReply, rep)
			}()
			return a, nil
		}
		if _, err := h.r.Stats("agent"); err == nil {
			t.Fatal("invalid identity reported as healthy")
		}
	}
}
