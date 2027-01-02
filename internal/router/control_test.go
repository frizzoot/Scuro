package router

import (
	"context"
	"io"
	"net"
	"net/netip"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"scuro/internal/proto"
)

func openControlled(t *testing.T, h *harness, req proto.ConnectRequest) (net.Conn, <-chan struct{}) {
	t.Helper()
	g, c := net.Pipe()
	done := make(chan struct{})
	go func() { h.r.Handle(c, h.vms["agent"]); close(done) }()
	t.Cleanup(func() { g.Close() })
	g.SetDeadline(time.Now().Add(3 * time.Second))
	if err := proto.Write(g, proto.TypeConnectRequest, req); err != nil {
		t.Fatal(err)
	}
	var rep proto.ConnectReply
	if err := proto.Read(g, proto.TypeConnectReply, &rep); err != nil || rep.Code != proto.CodeOK {
		t.Fatalf("open: %+v %v", rep, err)
	}
	return g, done
}
func waitControlDone(t *testing.T, done <-chan struct{}) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("cancelled data worker did not return")
	}
}
func TestControlCutsEstablishedInternetAndRoutes(t *testing.T) {
	for _, route := range []bool{false, true} {
		t.Run(map[bool]string{false: "internet", true: "route"}[route], func(t *testing.T) {
			h := newHarness(t)
			h.vms["agent"].Owner = 1000
			h.vms["gpu"].Owner = 2000
			var blocked atomic.Int64
			h.r.TrafficBlocked = func(uid int) bool { return int64(uid) == blocked.Load() }
			req := proto.ConnectRequest{Host: "api.example.com", Port: 443}
			owner := int64(1000)
			if route {
				req = proto.ConnectRequest{VM: "gpu", Port: 8000}
				owner = 2000
			}
			g, done := openControlled(t, h, req)
			if _, err := g.Write([]byte("ok")); err != nil {
				t.Fatal(err)
			}
			b := make([]byte, 2)
			if _, err := io.ReadFull(g, b); err != nil {
				t.Fatal(err)
			}
			blocked.Store(owner)
			if n := h.r.CutBlocked(); n == 0 {
				t.Fatal("did not cut active traffic")
			}
			if _, err := g.Read(b); err == nil {
				t.Fatal("connection survived block")
			}
			waitControlDone(t, done)
			if got := h.do(t, "agent", req); got != proto.CodeDenied {
				t.Fatalf("new traffic accepted: %s", got)
			}
			blocked.Store(-1)
			if got := h.do(t, "agent", req); got != proto.CodeOK {
				t.Fatal("explicit restore did not permit policy traffic")
			}
		})
	}
}
func TestControlCancelsPendingInternetDial(t *testing.T) {
	h := newHarness(t)
	h.vms["agent"].Owner = 1000
	var blocked atomic.Bool
	h.r.TrafficBlocked = func(uid int) bool { return uid == 1000 && blocked.Load() }
	entered, cancelled := make(chan struct{}), make(chan struct{})
	h.r.DialTCP = func(ctx context.Context, _ netip.AddrPort) (net.Conn, error) {
		close(entered)
		<-ctx.Done()
		close(cancelled)
		return nil, ctx.Err()
	}
	g, c := net.Pipe()
	defer g.Close()
	done := make(chan struct{})
	go func() { h.r.Handle(c, h.vms["agent"]); close(done) }()
	g.SetDeadline(time.Now().Add(3 * time.Second))
	proto.Write(g, proto.TypeConnectRequest, proto.ConnectRequest{Host: "api.example.com", Port: 443})
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("dial never entered")
	}
	blocked.Store(true)
	h.r.CutBlocked()
	waitControlDone(t, cancelled)
	waitControlDone(t, done)
}
func TestControlCancelsPendingDNSAndHostService(t *testing.T) {
	for _, dns := range []bool{true, false} {
		t.Run(map[bool]string{true: "dns", false: "host service"}[dns], func(t *testing.T) {
			h := newHarness(t)
			h.vms["agent"].Owner = 1000
			var blocked atomic.Bool
			h.r.TrafficBlocked = func(uid int) bool { return uid == 1000 && blocked.Load() }
			entered, cancelled := make(chan struct{}), make(chan struct{})
			req := proto.ConnectRequest{Host: "api.example.com", Port: 443}
			if dns {
				h.r.Resolver = controlResolver{entered, cancelled}
			} else {
				h.vms["agent"].SetPolicy(mustPolicy(t, `{"version":1,"name":"agent","image":{"min_tier":"native"},"resources":{"vcpus":1,"memory_mib":64},"gpu":{"mode":"none"},"network":{"host_services":[{"port":8080}]}}`))
				req = proto.ConnectRequest{Host: "host.scuro", Port: 8080}
				h.r.DialHost = func(ctx context.Context, _ netip.AddrPort) (net.Conn, error) {
					close(entered)
					<-ctx.Done()
					close(cancelled)
					return nil, ctx.Err()
				}
			}
			g, c := net.Pipe()
			defer g.Close()
			done := make(chan struct{})
			go func() { h.r.Handle(c, h.vms["agent"]); close(done) }()
			g.SetDeadline(time.Now().Add(3 * time.Second))
			proto.Write(g, proto.TypeConnectRequest, req)
			waitControlDone(t, entered)
			blocked.Store(true)
			h.r.CutBlocked()
			waitControlDone(t, cancelled)
			waitControlDone(t, done)
		})
	}
}

type controlResolver struct{ entered, cancelled chan struct{} }

func (r controlResolver) LookupNetIP(ctx context.Context, _, _ string) ([]netip.Addr, error) {
	close(r.entered)
	<-ctx.Done()
	close(r.cancelled)
	return nil, ctx.Err()
}
func TestControlHostForwardPendingAndEstablished(t *testing.T) {
	for _, pending := range []bool{true, false} {
		t.Run(map[bool]string{true: "pending", false: "established"}[pending], func(t *testing.T) {
			h := newHarness(t)
			h.vms["gpu"].Owner = 2000
			h.vms["gpu"].SetPolicy(mustPolicy(t, `{"version":1,"name":"gpu","image":{"min_tier":"native"},"resources":{"vcpus":1,"memory_mib":64},"gpu":{"mode":"none"},"network":{"listen":[{"port":8000,"from":["host"]}]}}`))
			var blocked atomic.Bool
			h.r.TrafficBlocked = func(uid int) bool { return uid == 2000 && blocked.Load() }
			entered, cancelled := make(chan struct{}), make(chan struct{})
			h.r.DialVM = func(ctx context.Context, _ uint32) (net.Conn, error) {
				close(entered)
				if pending {
					<-ctx.Done()
					close(cancelled)
					return nil, ctx.Err()
				}
				a, b := net.Pipe()
				go func() {
					defer b.Close()
					var hdr proto.InboundHeader
					if proto.Read(b, proto.TypeInboundHeader, &hdr) == nil {
						io.Copy(b, b)
					}
				}()
				return a, nil
			}
			g, c := net.Pipe()
			defer g.Close()
			done := make(chan struct{})
			codes := make(chan string, 1)
			go func() {
				defer c.Close()
				h.r.ServeHost(c, "gpu", 8000, func(code string) error { codes <- code; return nil })
				close(done)
			}()
			waitControlDone(t, entered)
			if !pending {
				select {
				case code := <-codes:
					if code != proto.CodeOK {
						t.Fatal(code)
					}
				case <-time.After(time.Second):
					t.Fatal("no forward reply")
				}
			}
			blocked.Store(true)
			h.r.CutBlocked()
			if pending {
				waitControlDone(t, cancelled)
			}
			waitControlDone(t, done)
			h.r.ServeHost(c, "gpu", 8000, func(code string) error {
				if code != proto.CodeDenied {
					t.Fatal("new forward accepted")
				}
				return nil
			})
		})
	}
}
func TestControlKeepsBootstrapAndManagementAvailable(t *testing.T) {
	h := newHarness(t)
	h.r.TrafficBlocked = func(int) bool { return true }
	g, c := net.Pipe()
	defer g.Close()
	go h.r.Handle(c, h.vms["agent"])
	g.SetDeadline(time.Now().Add(time.Second))
	if err := proto.Write(g, proto.TypeConnectRequest, proto.ConnectRequest{CA: true}); err != nil {
		t.Fatal(err)
	}
	var rep proto.CAReply
	if err := proto.Read(g, proto.TypeCAReply, &rep); err != nil || rep.Code != proto.CodeOK {
		t.Fatalf("bootstrap blocked: %+v %v", rep, err)
	}
	// The shared VM management transport deliberately does not consult the gate.
	h.r.DialVM = func(context.Context, uint32) (net.Conn, error) { a, b := net.Pipe(); b.Close(); return a, nil }
	conn, err := h.r.dialVM(context.Background(), h.vms["gpu"])
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
}
func TestControlRegistrationRaceDoesNotReleaseTraffic(t *testing.T) {
	h := newHarness(t)
	var blocked atomic.Bool
	h.r.TrafficBlocked = func(int) bool { return blocked.Load() }
	// A dialer that returns a connection concurrently with activation must not
	// leak a live upstream even if it fails to honor context cancellation.
	entered, release, upstreamClosed := make(chan struct{}), make(chan struct{}), make(chan struct{})
	h.r.DialTCP = func(context.Context, netip.AddrPort) (net.Conn, error) {
		close(entered)
		<-release
		a, b := net.Pipe()
		go func() {
			defer b.Close()
			var x [1]byte
			if _, err := b.Read(x[:]); err != nil {
				close(upstreamClosed)
			}
		}()
		return a, nil
	}
	g, c := net.Pipe()
	defer g.Close()
	done := make(chan struct{})
	go func() { h.r.Handle(c, h.vms["agent"]); close(done) }()
	g.SetDeadline(time.Now().Add(time.Second))
	if err := proto.Write(g, proto.TypeConnectRequest, proto.ConnectRequest{Host: "api.example.com", Port: 443}); err != nil {
		t.Fatal(err)
	}
	waitControlDone(t, entered)
	blocked.Store(true)
	h.r.CutBlocked()
	close(release)
	waitControlDone(t, done)
	waitControlDone(t, upstreamClosed)
}

// A stream that has not asked for anything yet stays open for a bootstrap
// request, and gets nothing else while the owner is blocked.
func TestControlRefusesTrafficAfterPendingBootstrap(t *testing.T) {
	h := newHarness(t)
	vm := h.vms["agent"]
	vm.Owner = 1000
	var blocked atomic.Bool
	h.r.TrafficBlocked = func(uid int) bool { return uid == 1000 && blocked.Load() }
	h.r.DialTCP = func(context.Context, netip.AddrPort) (net.Conn, error) {
		t.Error("dialed for a blocked owner")
		return nil, net.ErrClosed
	}
	g, c := net.Pipe()
	defer g.Close()
	registered, done := make(chan struct{}), make(chan struct{})
	go func() {
		h.r.acceptContext(context.Background(), c, vm, func() { close(registered) })
		close(done)
	}()
	waitControlDone(t, registered)
	blocked.Store(true)
	h.r.CutBlocked()
	g.SetDeadline(time.Now().Add(3 * time.Second))
	if err := proto.Write(g, proto.TypeConnectRequest, proto.ConnectRequest{Host: "api.example.com", Port: 443}); err != nil {
		t.Fatal(err)
	}
	var rep proto.ConnectReply
	if err := proto.Read(g, proto.TypeConnectReply, &rep); err != nil || rep.Code != proto.CodeDenied {
		t.Fatalf("%+v %v", rep, err)
	}
	waitControlDone(t, done)
}

func TestControlClosesBothSocketsBeforeReturning(t *testing.T) {
	h := newHarness(t)
	var blocked atomic.Bool
	h.r.TrafficBlocked = func(int) bool { return blocked.Load() }
	guest, c := net.Pipe()
	defer guest.Close()
	defer c.Close()
	out, peer := net.Pipe()
	defer out.Close()
	defer peer.Close()
	ctx, done, ok := h.r.dataContext(context.Background(), c, h.vms["agent"], nil, workloadOperation)
	defer done()
	if !ok || !h.r.attachDataConn(ctx, out) {
		t.Fatal("could not track sockets")
	}
	blocked.Store(true)
	h.r.CutBlocked()
	if _, err := out.Write([]byte("late")); err == nil {
		t.Fatal("upstream survived a completed block")
	}
	if _, err := c.Write([]byte("late")); err == nil {
		t.Fatal("guest socket survived a completed block")
	}
}

func TestStreamIsRegisteredOnceAndCutOnce(t *testing.T) {
	h := newHarness(t)
	vm := h.vms["agent"]
	var blocked atomic.Bool
	h.r.TrafficBlocked = func(int) bool { return blocked.Load() }
	open := func() net.Conn {
		g, c := net.Pipe()
		t.Cleanup(func() { g.Close() })
		go h.r.accept(c, vm)
		g.SetDeadline(time.Now().Add(3 * time.Second))
		return g
	}
	g := open()
	if err := proto.Write(g, proto.TypeConnectRequest, proto.ConnectRequest{Host: "api.example.com", Port: 443}); err != nil {
		t.Fatal(err)
	}
	var rep proto.ConnectReply
	if err := proto.Read(g, proto.TypeConnectReply, &rep); err != nil || rep.Code != proto.CodeOK {
		t.Fatalf("open: %+v %v", rep, err)
	}
	// A second stream has only begun, and may still be a bootstrap request.
	early := open()
	for end := time.Now().Add(2 * time.Second); ; runtime.Gosched() {
		h.r.dataMu.Lock()
		n := len(h.r.data)
		h.r.dataMu.Unlock()
		if n == 2 {
			break
		}
		if time.Now().After(end) {
			t.Fatalf("%d operations for two streams", n)
		}
	}
	blocked.Store(true)
	if n := h.r.CutBlocked(); n != 1 {
		t.Errorf("cut %d, want the one stream with traffic", n)
	}
	if err := proto.Write(early, proto.TypeConnectRequest, proto.ConnectRequest{CA: true}); err != nil {
		t.Fatal(err)
	}
	var ca proto.CAReply
	if err := proto.Read(early, proto.TypeCAReply, &ca); err != nil || ca.Code != proto.CodeOK {
		t.Fatalf("bootstrap: %+v %v", ca, err)
	}
}
