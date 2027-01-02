package router

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"scuro/internal/policy"
	"scuro/internal/proto"
)

type registry map[string]*VM

func (r registry) ByCID(cid uint32) (*VM, bool) {
	for _, v := range r {
		if v.CID == cid {
			return v, true
		}
	}
	return nil, false
}
func (r registry) ByName(n string) (*VM, bool) { v, ok := r[n]; return v, ok }
func (r registry) Running() []*VM              { return slices.Collect(maps.Values(r)) }

type fakeResolver map[string][]netip.Addr

func (f fakeResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	if a, ok := f[host]; ok {
		return a, nil
	}
	return nil, errors.New("nxdomain")
}

func mustPolicy(t *testing.T, doc string) *policy.Policy {
	t.Helper()
	p, err := policy.Parse([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

const agentPolicy = `{"version":1,"name":"agent","image":{"min_tier":"native"},
 "resources":{"vcpus":1,"memory_mib":64},"gpu":{"mode":"none"},
 "network":{"egress":[
   {"host":"api.example.com","ports":[443],"access":"full"},
   {"host":"*.cdn.example.net","ports":[443],"access":"full"},
   {"host":"rebind.example.org","ports":[443],"access":"full"},
   {"cidr":"8.8.8.0/24","ports":[443],"access":"full"}],
  "routes":[{"to":"gpu","port":8000},{"to":"other","port":9000}],
  "connect_rate":{"per_second":1,"burst":50}}}`

const gpuPolicy = `{"version":1,"name":"gpu","image":{"min_tier":"native"},
 "resources":{"vcpus":1,"memory_mib":64},"gpu":{"mode":"none"},
 "network":{"listen":[{"port":8000,"from":["agent"]}]}}`

const otherPolicy = `{"version":1,"name":"other","image":{"min_tier":"native"},
 "resources":{"vcpus":1,"memory_mib":64},"gpu":{"mode":"none"},
 "network":{"listen":[{"port":9001,"from":["agent"]}]}}`

type harness struct {
	r      *Router
	vms    registry
	mu     sync.Mutex
	dialed []netip.AddrPort
	echo   net.Listener
}

func newHarness(t *testing.T) *harness {
	h := &harness{vms: registry{
		"agent": {Name: "agent", CID: 3, Policy: mustPolicy(t, agentPolicy)},
		"gpu":   {Name: "gpu", CID: 4, Policy: mustPolicy(t, gpuPolicy)},
		"other": {Name: "other", CID: 5, Policy: mustPolicy(t, otherPolicy)},
	}}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	h.echo = l
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { io.Copy(c, c); c.Close() }()
		}
	}()
	h.r = New(h.vms, slog.New(slog.NewTextHandler(io.Discard, nil)))
	h.r.Resolver = fakeResolver{
		"api.example.com":     {netip.MustParseAddr("93.184.216.34")},
		"img.cdn.example.net": {netip.MustParseAddr("2606:2800:220:1::1")},
		"rebind.example.org":  {netip.MustParseAddr("93.184.216.35"), netip.MustParseAddr("127.0.0.1")},
	}
	// Every allowed dial lands on the local echo server; the test checks
	// which outside address the router chose.
	h.r.DialTCP = func(ctx context.Context, ap netip.AddrPort) (net.Conn, error) {
		h.mu.Lock()
		h.dialed = append(h.dialed, ap)
		h.mu.Unlock()
		return net.Dial("tcp", l.Addr().String())
	}
	h.r.DialVM = func(ctx context.Context, cid uint32) (net.Conn, error) {
		a, b := net.Pipe()
		go func() {
			var hdr proto.InboundHeader
			if err := proto.Read(b, proto.TypeInboundHeader, &hdr); err != nil || hdr.From != "agent" {
				b.Close()
				return
			}
			io.Copy(b, b)
			b.Close()
		}()
		return a, nil
	}
	return h
}

// do sends one request as vm and returns the reply code. On ok it also
// checks an echo round trip through the spliced stream.
func (h *harness) do(t *testing.T, vm string, req proto.ConnectRequest) string {
	t.Helper()
	guest, host := net.Pipe()
	go h.r.Handle(host, h.vms[vm])
	defer guest.Close()
	guest.SetDeadline(time.Now().Add(3 * time.Second))
	if err := proto.Write(guest, proto.TypeConnectRequest, req); err != nil {
		t.Fatal(err)
	}
	var rep proto.ConnectReply
	if err := proto.Read(guest, proto.TypeConnectReply, &rep); err != nil {
		t.Fatal(err)
	}
	// The guest is told the code and nothing else. The reason is in the host log.
	if rep.Message != "" {
		t.Errorf("the reply to the guest carries text: %q", rep.Message)
	}
	if rep.Code == proto.CodeOK {
		guest.Write([]byte("hi"))
		buf := make([]byte, 2)
		if _, err := io.ReadFull(guest, buf); err != nil || string(buf) != "hi" {
			t.Fatalf("echo through splice failed: %q %v", buf, err)
		}
	}
	return rep.Code
}

func TestDecisions(t *testing.T) {
	h := newHarness(t)
	cases := []struct {
		name string
		vm   string
		req  proto.ConnectRequest
		want string
	}{
		{"allowed host", "agent", proto.ConnectRequest{Host: "api.example.com", Port: 443}, proto.CodeOK},
		{"case and trailing dot", "agent", proto.ConnectRequest{Host: "API.Example.COM.", Port: 443}, proto.CodeOK},
		{"wildcard", "agent", proto.ConnectRequest{Host: "img.cdn.example.net", Port: 443}, proto.CodeOK},
		{"wildcard apex", "agent", proto.ConnectRequest{Host: "cdn.example.net", Port: 443}, proto.CodeDenied},
		{"suffix trick", "agent", proto.ConnectRequest{Host: "evilcdn.example.net", Port: 443}, proto.CodeDenied},
		{"wrong port", "agent", proto.ConnectRequest{Host: "api.example.com", Port: 80}, proto.CodeDenied},
		{"unlisted host", "agent", proto.ConnectRequest{Host: "evil.com", Port: 443}, proto.CodeDenied},
		{"unicode host", "agent", proto.ConnectRequest{Host: "аpi.example.com", Port: 443}, proto.CodeDenied},
		{"empty label", "agent", proto.ConnectRequest{Host: "a..cdn.example.net", Port: 443}, proto.CodeDenied},
		{"rebinding name", "agent", proto.ConnectRequest{Host: "rebind.example.org", Port: 443}, proto.CodeDenied},
		{"cidr literal", "agent", proto.ConnectRequest{Host: "8.8.8.8", Port: 443}, proto.CodeOK},
		{"mapped literal", "agent", proto.ConnectRequest{Host: "::ffff:8.8.8.8", Port: 443}, proto.CodeOK},
		{"literal outside cidr", "agent", proto.ConnectRequest{Host: "9.9.9.9", Port: 443}, proto.CodeDenied},
		{"loopback literal", "agent", proto.ConnectRequest{Host: "127.0.0.1", Port: 443}, proto.CodeDenied},
		{"metadata literal", "agent", proto.ConnectRequest{Host: "169.254.169.254", Port: 80}, proto.CodeDenied},
		{"dns port", "agent", proto.ConnectRequest{Host: "8.8.8.8", Port: 53}, proto.CodeDenied},
		{"no port", "agent", proto.ConnectRequest{Host: "api.example.com"}, proto.CodeBadRequest},
		{"host and vm", "agent", proto.ConnectRequest{Host: "api.example.com", VM: "gpu", Port: 443}, proto.CodeBadRequest},
		{"vm route", "agent", proto.ConnectRequest{VM: "gpu", Port: 8000}, proto.CodeOK},
		{"vm route wrong port", "agent", proto.ConnectRequest{VM: "gpu", Port: 8001}, proto.CodeDenied},
		{"vm route callee disagrees", "agent", proto.ConnectRequest{VM: "other", Port: 9000}, proto.CodeDenied},
		{"vm route reverse", "gpu", proto.ConnectRequest{VM: "agent", Port: 8000}, proto.CodeDenied},
		{"vm unknown", "agent", proto.ConnectRequest{VM: "ghost", Port: 8000}, proto.CodeDenied},
		{"vm self", "agent", proto.ConnectRequest{VM: "agent", Port: 8000}, proto.CodeDenied},
		{"other vm has no egress", "gpu", proto.ConnectRequest{Host: "api.example.com", Port: 443}, proto.CodeDenied},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := h.do(t, c.vm, c.req); got != c.want {
				t.Errorf("got %s, want %s", got, c.want)
			}
		})
	}
	// The router must dial the address it resolved, never the guest's text.
	want := map[netip.AddrPort]bool{
		netip.MustParseAddrPort("93.184.216.34:443"):        true,
		netip.MustParseAddrPort("[2606:2800:220:1::1]:443"): true,
		netip.MustParseAddrPort("8.8.8.8:443"):              true,
	}
	for _, ap := range h.dialed {
		if !want[ap] {
			t.Errorf("dialed unexpected %s", ap)
		}
	}
}

func TestRateLimit(t *testing.T) {
	h := newHarness(t)
	h.vms["agent"].Policy.Network.ConnectRate = &policy.Rate{PerSecond: 1, Burst: 2}
	req := proto.ConnectRequest{Host: "api.example.com", Port: 443}
	got := []string{h.do(t, "agent", req), h.do(t, "agent", req), h.do(t, "agent", req)}
	if got[0] != proto.CodeOK || got[1] != proto.CodeOK || got[2] != proto.CodeRateLimited {
		t.Fatalf("got %v", got)
	}
}

func TestMalformedRequest(t *testing.T) {
	h := newHarness(t)
	guest, host := net.Pipe()
	go h.r.Handle(host, h.vms["agent"])
	guest.SetDeadline(time.Now().Add(3 * time.Second))
	guest.Write([]byte{0, 0, 0xff, 0xff}) // claims a frame over MaxFrame
	var rep proto.ConnectReply
	if err := proto.Read(guest, proto.TypeConnectReply, &rep); err != nil || rep.Code != proto.CodeBadRequest {
		t.Fatalf("got %+v, %v", rep, err)
	}
}

func TestSlowRequestTimesOut(t *testing.T) {
	h := newHarness(t)
	h.r.RequestTimeout = 50 * time.Millisecond
	guest, host := net.Pipe()
	done := make(chan struct{})
	go func() { h.r.Handle(host, h.vms["agent"]); close(done) }()
	go io.Copy(io.Discard, guest)
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("handler did not give up on a silent guest")
	}
}

func TestGuardedDialRefusesDenied(t *testing.T) {
	for _, s := range []string{"127.0.0.1:1", "[::1]:1", "10.0.0.1:1", "169.254.169.254:80"} {
		if _, err := guardedDial(context.Background(), netip.MustParseAddrPort(s)); err == nil {
			t.Errorf("dialed %s", s)
		}
	}
}

// A dead first address (broken IPv6, say) must not use up the whole dial
// budget: the next address still gets its share and the connect succeeds.
func TestDeadFirstAddressFallsBack(t *testing.T) {
	h := newHarness(t)
	h.r.DialTimeout = 1 * time.Second
	dead := netip.MustParseAddr("2606:2800:220:1::1")
	h.r.Resolver = fakeResolver{"api.example.com": {dead, netip.MustParseAddr("93.184.216.34")}}
	echo := h.echo.Addr().String()
	h.r.DialTCP = func(ctx context.Context, ap netip.AddrPort) (net.Conn, error) {
		if ap.Addr() == dead {
			<-ctx.Done() // never answers, like a route that drops packets
			return nil, ctx.Err()
		}
		return net.Dial("tcp", echo)
	}
	start := time.Now()
	if got := h.do(t, "agent", proto.ConnectRequest{Host: "api.example.com", Port: 443}); got != proto.CodeOK {
		t.Fatalf("got %s", got)
	}
	if d := time.Since(start); d > 900*time.Millisecond {
		t.Errorf("fallback took %v; the dead address used more than its share", d)
	}
}

func TestServeHost(t *testing.T) {
	h := newHarness(t)
	h.vms["srv"] = &VM{Name: "srv", CID: 6, Policy: mustPolicy(t, `{"version":1,"name":"srv","image":{"min_tier":"native"},
 "resources":{"vcpus":1,"memory_mib":64},"gpu":{"mode":"none"},
 "network":{"listen":[{"port":8080,"from":["host"]},{"port":8081,"from":["agent"]}]}}`)}
	var from string
	h.r.DialVM = func(ctx context.Context, cid uint32) (net.Conn, error) {
		a, b := net.Pipe()
		go func() {
			var hdr proto.InboundHeader
			if err := proto.Read(b, proto.TypeInboundHeader, &hdr); err != nil {
				b.Close()
				return
			}
			from = hdr.From
			io.Copy(b, b)
			b.Close()
		}()
		return a, nil
	}
	serve := func(name string, port int) (string, net.Conn) {
		client, server := net.Pipe()
		code := make(chan string, 1)
		go func() {
			defer server.Close()
			h.r.ServeHost(server, name, port, func(c string) error { code <- c; return nil })
		}()
		return <-code, client
	}
	for name, c := range map[string]struct {
		vm   string
		port int
		want string
	}{
		"host not in from": {"srv", 8081, proto.CodeDenied},
		"port not listed":  {"srv", 9000, proto.CodeDenied},
		"no listen at all": {"agent", 8080, proto.CodeDenied},
		"unknown vm":       {"nope", 8080, proto.CodeDenied},
		"bad port":         {"srv", 0, proto.CodeBadRequest},
	} {
		if got, cl := serve(c.vm, c.port); got != c.want {
			t.Errorf("%s: got %s, want %s", name, got, c.want)
			cl.Close()
		}
	}
	got, cl := serve("srv", 8080)
	if got != proto.CodeOK {
		t.Fatalf("got %s", got)
	}
	defer cl.Close()
	cl.SetDeadline(time.Now().Add(2 * time.Second))
	cl.Write([]byte("ping"))
	buf := make([]byte, 4)
	if _, err := io.ReadFull(cl, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("echo through forward: %q %v", buf, err)
	}
	if from != "host" {
		t.Errorf("guest was told the peer is %q", from)
	}
}

func TestHostForwardCheckUsesPolicyAndGuestOutcome(t *testing.T) {
	h := newHarness(t)
	h.vms["srv"] = &VM{Name: "srv", CID: 6, Policy: mustPolicy(t, `{"version":1,"name":"srv","image":{"min_tier":"native"},
 "resources":{"vcpus":1,"memory_mib":64},"gpu":{"mode":"none"},
 "network":{"listen":[{"port":8080,"from":["host"]}]}}`)}
	for _, tt := range []struct {
		port  int
		guest string
		want  string
	}{
		{8081, "", proto.CodeDenied},
		{8080, "", proto.CodeUnconfirmed},
		{8080, proto.CodeServiceUnavailable, proto.CodeServiceUnavailable},
		{8080, proto.CodeOK, proto.CodeOK},
	} {
		var dialed bool
		h.r.DialVM = func(ctx context.Context, cid uint32) (net.Conn, error) {
			dialed = true
			a, b := net.Pipe()
			go func() {
				defer b.Close()
				var header proto.InboundHeader
				if err := proto.Read(b, proto.TypeInboundHeader, &header); err != nil || header.Port != 0 || header.ProbePort != 8080 || header.From != "host" {
					t.Errorf("probe header %+v, error %v", header, err)
					return
				}
				if tt.guest != "" {
					proto.Write(b, proto.TypeProbeReply, proto.ConnectReply{Code: tt.guest})
				}
			}()
			return a, nil
		}
		a, b := net.Pipe()
		var got string
		h.r.ServeHostInstance(a, "srv", "", tt.port, true, false, func(code string) error {
			got = code
			return nil
		})
		a.Close()
		b.Close()
		if got != tt.want || dialed != (tt.port == 8080) {
			t.Errorf("port %d: code %q, dialed %t, want code %q", tt.port, got, dialed, tt.want)
		}
	}
}

func TestEndToEndMustMatch(t *testing.T) {
	h := newHarness(t)
	req := proto.ConnectRequest{VM: "gpu", Port: 8000}
	h.vms["agent"].EndToEnd = true
	if got := h.do(t, "agent", req); got != proto.CodeDenied {
		t.Errorf("only the caller end to end: got %s", got)
	}
	h.vms["agent"].EndToEnd, h.vms["gpu"].EndToEnd = false, true
	if got := h.do(t, "agent", req); got != proto.CodeDenied {
		t.Errorf("only the callee end to end: got %s", got)
	}
	h.vms["agent"].EndToEnd = true
	if got := h.do(t, "agent", req); got != proto.CodeOK {
		t.Errorf("both end to end: got %s", got)
	}
	// Outside destinations do not involve another agent.
	if got := h.do(t, "agent", proto.ConnectRequest{Host: "api.example.com", Port: 443}); got != proto.CodeOK {
		t.Errorf("egress from an end-to-end VM: got %s", got)
	}
}
