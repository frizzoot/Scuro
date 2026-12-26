package router

import (
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"scuro/internal/policy"
	"scuro/internal/proto"
)

func withNetwork(t *testing.T, extra string) *policy.Policy {
	t.Helper()
	return mustPolicy(t, strings.Replace(agentPolicy, `"connect_rate"`, extra+`,"connect_rate"`, 1))
}

// open runs a connect through Handle and returns the guest end of the stream.
func (h *harness) openStream(t *testing.T, req proto.ConnectRequest) (net.Conn, string) {
	t.Helper()
	guest, host := net.Pipe()
	go h.r.Handle(host, h.vms["agent"])
	t.Cleanup(func() { guest.Close() })
	guest.SetDeadline(time.Now().Add(10 * time.Second))
	if err := proto.Write(guest, proto.TypeConnectRequest, req); err != nil {
		t.Fatal(err)
	}
	var rep proto.ConnectReply
	if err := proto.Read(guest, proto.TypeConnectReply, &rep); err != nil {
		t.Fatal(err)
	}
	return guest, rep.Code
}

func TestShaperPacesAboveBurst(t *testing.T) {
	var s shaper
	// 8 Mbit/s = 1 MB/s, so the burst is 1 MB.
	if d := s.wait(900_000, 8); d != 0 {
		t.Fatalf("burst delayed %v", d)
	}
	d := s.wait(600_000, 8) // 500 kB over
	if d < 400*time.Millisecond || d > 600*time.Millisecond {
		t.Fatalf("delay %v, want about 500ms", d)
	}
	if d := (&shaper{}).wait(1<<30, 0); d != 0 {
		t.Fatal("no limit must not delay")
	}
}

func TestBudgetCutsUpload(t *testing.T) {
	h := newHarness(t)
	h.vms["agent"].Policy = withNetwork(t, `"byte_budget":{"upload_mib":1}`)
	g, code := h.openStream(t, proto.ConnectRequest{Host: "api.example.com", Port: 443})
	if code != proto.CodeOK {
		t.Fatal(code)
	}
	go io.Copy(io.Discard, g)
	var sent int
	buf := make([]byte, 64<<10)
	for sent < 4<<20 {
		n, err := g.Write(buf)
		sent += n
		if err != nil {
			break
		}
	}
	// The echo server sends everything back, so the download side is not
	// limited here; the upload stops at the budget (plus what was in flight).
	h.vms["agent"].bwMu.Lock()
	up := h.vms["agent"].budgets[""].up
	h.vms["agent"].bwMu.Unlock()
	if up != 1<<20 {
		t.Fatalf("counted %d bytes, want exactly %d", up, 1<<20)
	}
	if _, code := h.openStream(t, proto.ConnectRequest{Host: "api.example.com", Port: 443}); code != proto.CodeRateLimited {
		t.Fatalf("new connection after the budget: %s", code)
	}
}

func TestBudgetPerDestinationAndPeriod(t *testing.T) {
	h := newHarness(t)
	vm := h.vms["agent"]
	vm.Policy = withNetwork(t, `"byte_budget":{"upload_mib":1,"per_destination":true,"period":"hour"}`)
	if got := vm.charge("host:api.example.com", true, 1<<20); got != 1<<20 {
		t.Fatalf("got %d", got)
	}
	if got := vm.charge("host:api.example.com", true, 10); got != 0 {
		t.Fatalf("over budget still passed %d", got)
	}
	if got := vm.charge("host:*.cdn.example.net", true, 10); got != 10 {
		t.Fatalf("other destination shares the budget: %d", got)
	}
	// A new period starts the counters over.
	vm.bwMu.Lock()
	vm.budgets["host:api.example.com"].window = vm.budgets["host:api.example.com"].window.Add(-time.Hour)
	vm.bwMu.Unlock()
	if got := vm.charge("host:api.example.com", true, 100); got != 100 {
		t.Fatalf("period did not reset: %d", got)
	}
	// Wildcard names share one destination.
	p := vm.Pol()
	a := ruleKey(p, "a.cdn.example.net", netip.Addr{}, 443)
	b := ruleKey(p, "b.cdn.example.net", netip.Addr{}, 443)
	if a != b || a != "host:*.cdn.example.net" {
		t.Fatalf("keys %q %q", a, b)
	}
}

func TestBandwidthSlowsDownload(t *testing.T) {
	h := newHarness(t)
	// 1 Mbit/s = 125 kB/s with a 125 kB burst: 250 kB takes about a second.
	h.vms["agent"].Policy = withNetwork(t, `"bandwidth":{"down_mbit":1}`)
	g, code := h.openStream(t, proto.ConnectRequest{Host: "api.example.com", Port: 443})
	if code != proto.CodeOK {
		t.Fatal(code)
	}
	go func() { g.Write(make([]byte, 250_000)) }() // echoed back, so it is "download"
	start := time.Now()
	if _, err := io.ReadFull(g, make([]byte, 250_000)); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d < 700*time.Millisecond {
		t.Fatalf("250 kB came back in %v at 1 Mbit/s", d)
	}
}

func TestNoLimitsNoDelay(t *testing.T) {
	h := newHarness(t)
	g, code := h.openStream(t, proto.ConnectRequest{Host: "api.example.com", Port: 443})
	if code != proto.CodeOK {
		t.Fatal(code)
	}
	go func() { g.Write(make([]byte, 1<<20)) }()
	start := time.Now()
	if _, err := io.ReadFull(g, make([]byte, 1<<20)); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("unlimited transfer took %v", d)
	}
}

func TestFullBudgetTableStaysClosed(t *testing.T) {
	vm := newHarness(t).vms["agent"]
	vm.Policy = withNetwork(t, `"byte_budget":{"upload_mib":1,"per_destination":true,"period":"hour"}`)
	key := func(i int) string { return "host:" + strconv.Itoa(i) }
	for i := range maxBudgetKeys {
		if got := vm.charge(key(i), true, 1<<20); got != 1<<20 {
			t.Fatalf("destination %d got %d", i, got)
		}
	}
	if got := vm.charge(key(0), true, 1); got != 0 {
		t.Errorf("a known destination got %d bytes over its budget from the full table", got)
	}
	if got := vm.charge("host:new", true, 1); got != 0 {
		t.Errorf("a destination that cannot be counted got %d bytes", got)
	}
	// Counters of an earlier period make room.
	vm.bwMu.Lock()
	vm.budgets[key(7)].window = vm.budgets[key(7)].window.Add(-time.Hour)
	vm.bwMu.Unlock()
	if got := vm.charge("host:new", true, 5); got != 5 {
		t.Errorf("no room after the period of another destination ended: %d", got)
	}
	if got := vm.charge(key(8), true, 1); got != 0 {
		t.Errorf("a spent destination of this period started over: %d", got)
	}
}

// Both directions here owe the shaper minutes when the stream is cut.
func TestCutEndsAPausedStream(t *testing.T) {
	for name, cut := range map[string]func(*harness, *atomic.Bool){
		"policy": func(h *harness, _ *atomic.Bool) {
			h.vms["agent"].SetPolicy(mustPolicy(t, strings.Replace(agentPolicy, "api.example.com", "gone.example.com", 1)))
			h.r.Revalidate()
		},
		"controls": func(h *harness, blocked *atomic.Bool) { blocked.Store(true); h.r.CutBlocked() },
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			var blocked atomic.Bool
			h.r.TrafficBlocked = func(int) bool { return blocked.Load() }
			vm := h.vms["agent"]
			vm.Policy = withNetwork(t, `"bandwidth":{"up_mbit":1,"down_mbit":1}`)
			g, done := openControlled(t, h, proto.ConnectRequest{Host: "api.example.com", Port: 443})
			vm.shapeUp.wait(100<<20, 1)
			vm.shapeDown.wait(100<<20, 1)
			if _, err := g.Write([]byte("x")); err != nil {
				t.Fatal(err)
			}
			time.Sleep(20 * time.Millisecond) // into the pause
			cut(h, &blocked)
			waitControlDone(t, done)
		})
	}
}
