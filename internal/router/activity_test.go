package router

import (
	"fmt"
	"math"
	"net"
	"strings"
	"testing"
	"time"

	"scuro/internal/proto"
)

func activityOf(v *VM, host string, code Cause) (ActivityEntry, bool) {
	for _, e := range v.Activity().Entries {
		if e.Host == host && e.Code == code {
			return e, true
		}
	}
	return ActivityEntry{}, false
}

func TestActivityCountsSites(t *testing.T) {
	h := newHarness(t)
	vm := h.vms["agent"]
	vm.StartActivity()
	start := vm.Activity()
	if len(start.Epoch) != 32 || start.Seq != 0 || start.Since.IsZero() || start.Entries == nil {
		t.Fatalf("%+v", start)
	}
	h.do(t, "agent", proto.ConnectRequest{Host: "Evil.com.", Port: 443})
	h.do(t, "agent", proto.ConnectRequest{Host: "evil.com", Port: 443})
	h.do(t, "agent", proto.ConnectRequest{Host: "api.example.com", Port: 443})
	h.do(t, "agent", proto.ConnectRequest{Host: "::ffff:9.9.9.9", Port: 443})
	h.do(t, "agent", proto.ConnectRequest{Host: "fe80::1%secret", Port: 443})
	h.do(t, "agent", proto.ConnectRequest{Host: "http://x/?token=secret", Port: 443})
	// Not outside: they are not in the list and do not count.
	h.do(t, "agent", proto.ConnectRequest{Host: "host.scuro", Port: 8080})
	h.do(t, "agent", proto.ConnectRequest{Host: "HOST.scuro.", Port: 8080})
	h.do(t, "agent", proto.ConnectRequest{VM: "gpu", Port: 8000})
	h.do(t, "agent", proto.ConnectRequest{VM: "ghost", Port: 8000})
	h.do(t, "agent", proto.ConnectRequest{VM: "gpu.lab", Port: 8000})
	waitOpened(t, vm)
	a := vm.Activity()
	if a.Epoch != start.Epoch || a.Seq != 6 || len(a.Entries) != 5 || a.Dropped != 0 {
		t.Fatalf("%+v", a)
	}
	if e, ok := activityOf(vm, "evil.com", NoRule); !ok || e.Count != 2 || e.Kind != KindRefused || e.Port != 443 || e.LastSeq != 2 {
		t.Errorf("%+v", e)
	}
	if e, ok := activityOf(vm, "api.example.com", Opened); !ok || e.Count != 1 || e.LastSeq != 3 {
		t.Errorf("%+v", e)
	}
	for _, host := range []string{"9.9.9.9", "fe80::1"} {
		if _, ok := activityOf(vm, host, AddressNotAllowed); !ok {
			t.Errorf("no row for %s", host)
		}
	}
	if _, ok := activityOf(vm, "", NameNotAllowed); !ok {
		t.Error("no row for an invalid name")
	}
	if strings.Contains(fmt.Sprintf("%+v", a), "secret") {
		t.Error("text of the guest was kept")
	}
}

// 10,000 refused names remove neither an opened row nor use more memory.
func TestActivityFlood(t *testing.T) {
	v := &VM{}
	v.note(target{host: "good.example", port: 443, kind: "egress"}, proto.CodeOK, Opened, "")
	for range 20 {
		v.note(target{host: "often.example", port: 443, kind: "egress"}, proto.CodeDenied, NoRule, "")
	}
	for i := range 10000 {
		v.note(target{host: fmt.Sprintf("n%d.example", i), port: 443, kind: "egress"}, proto.CodeDenied, NoRule, "")
	}
	a := v.Activity()
	if _, ok := activityOf(v, "good.example", Opened); !ok {
		t.Error("the flood removed the opened row")
	}
	if _, ok := activityOf(v, "n9999.example", NoRule); !ok {
		t.Error("the newest row is missing")
	}
	// The row with 20 connections counts once.
	if len(a.Entries) != maxActivity+1 || a.Dropped != 10001-maxActivity || a.Seq != 10021 {
		t.Errorf("%d rows, %d dropped, seq %d", len(a.Entries), a.Dropped, a.Seq)
	}
}

func TestActivityKeepsWhatIsUsed(t *testing.T) {
	v := &VM{}
	for i := range maxActivity + 10 {
		v.note(target{host: "used.example", port: 443, kind: "egress"}, proto.CodeDenied, NoRule, "")
		v.note(target{host: fmt.Sprintf("n%d.example", i), port: 443, kind: "egress"}, proto.CodeDenied, NoRule, "")
	}
	if e, ok := activityOf(v, "used.example", NoRule); !ok || e.Count != maxActivity+10 {
		t.Errorf("%+v", e)
	}
}

func TestActivityCountersStop(t *testing.T) {
	n := uint64(math.MaxUint64)
	addTo(&n, 1)
	if n != math.MaxUint64 {
		t.Error(n)
	}
}

func TestActivityEvents(t *testing.T) {
	h := newHarness(t)
	vm := h.vms["agent"]
	h.do(t, "agent", proto.ConnectRequest{Host: "api.example.com"})
	h.vms["agent"].Policy.Network.ConnectRate.Burst = 1
	h.do(t, "agent", proto.ConnectRequest{Host: "api.example.com", Port: 443})
	a := vm.Activity()
	if a.Events.Malformed != 1 || a.Events.RateLimited > 1 || len(a.Entries) > 1 {
		t.Errorf("%+v", a)
	}
}

// Connections over the limit are closed before the router reads what they
// want. They count too.
func TestActivityCountsOverload(t *testing.T) {
	h := newHarness(t)
	h.r.MaxConnectionsPerVM = 1
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- h.r.serve(l, func(net.Conn) (uint32, bool) { return 3, true }, false) }()
	for range 3 {
		c, err := net.Dial("tcp", l.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
	}
	vm := h.vms["agent"]
	for end := time.Now().Add(3 * time.Second); vm.Activity().Events.TooManyStreams != 2; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("%+v", vm.Activity())
		}
	}
	l.Close()
	<-done
}

func BenchmarkNoteOpened(b *testing.B) {
	v := &VM{}
	t := target{host: "good.example", port: 443, kind: "egress"}
	for b.Loop() {
		v.note(t, proto.CodeOK, Opened, "")
	}
}

func BenchmarkNoteFlood(b *testing.B) {
	v := &VM{}
	names := make([]string, 1000)
	for i := range names {
		names[i] = fmt.Sprintf("n%d.example", i)
	}
	i := 0
	for b.Loop() {
		v.note(target{host: names[i%len(names)], port: 443, kind: "egress"}, proto.CodeDenied, NoRule, "")
		i++
	}
}
