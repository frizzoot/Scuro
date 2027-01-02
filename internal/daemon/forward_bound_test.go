package daemon

import (
	"net"
	"strings"
	"testing"
	"time"

	"scuro/internal/helperipc"
	"scuro/internal/proto"
)

// forwardReply runs one forward request on the daemon and returns its reply
// and whether the router was reached.
func forwardReply(t *testing.T, d *Daemon, req helperipc.Request) (helperipc.Response, string) {
	t.Helper()
	reached := ""
	d.Forward = func(c net.Conn, name, instance string, port int, probe, login bool, reply func(string) error) {
		reached = instance
		reply(proto.CodeOK)
	}
	client, server := unixPair(t)
	client.SetDeadline(time.Now().Add(3 * time.Second))
	done := make(chan struct{})
	go func() { defer close(done); d.forward(server, 1000, req) }()
	var r helperipc.Response
	if err := proto.ReadMax(client, TypeResponse, &r, helperipc.MaxFrame); err != nil {
		t.Fatal(err)
	}
	<-done
	return r, reached
}

// A bound forward reaches only the boot it names. A restart in between, a
// plain forward that carries a boot, and a bound one without one are all
// refused before the router is reached.
func TestBoundForwardReachesOnlyItsBoot(t *testing.T) {
	d, _ := newLife(t)
	first := must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStart, Policy: pol, Image: "base"})).VMs[0]
	r, reached := forwardReply(t, d, helperipc.Request{Op: helperipc.OpForwardBound, Name: "demo", Port: 22, ExpectedInstance: first.Instance})
	if r.Error != "" || reached != first.Instance {
		t.Fatalf("the current boot: %+v reached %q", r, reached)
	}
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpRestart, Name: "demo", ExpectedInstance: first.Instance}))
	r, reached = forwardReply(t, d, helperipc.Request{Op: helperipc.OpForwardBound, Name: "demo", Port: 22, ExpectedInstance: first.Instance})
	if reached != "" || !strings.HasSuffix(r.Error, ": "+proto.CodeInstanceChanged) {
		t.Fatalf("a stale boot: %+v reached %q", r, reached)
	}
	for _, req := range []helperipc.Request{
		{Op: helperipc.OpForwardBound, Name: "demo", Port: 22},
		{Op: helperipc.OpForward, Name: "demo", Port: 22, ExpectedInstance: first.Instance},
		{Op: helperipc.OpForwardCheck, Name: "demo", Port: 22, ExpectedInstance: first.Instance},
	} {
		if r, reached := forwardReply(t, d, req); reached != "" || r.Error == "" {
			t.Errorf("%s with instance %q: %+v reached %q", req.Op, req.ExpectedInstance, r, reached)
		}
	}
}

// A daemon that does not know the bound forward answers it as an ordinary
// request, which refuses it: the boot it names is never ignored.
func TestBoundForwardIsNotAnOrdinaryRequest(t *testing.T) {
	d, _ := newLife(t)
	vm := must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStart, Policy: pol, Image: "base"})).VMs[0]
	if r := d.DoAs(1000, helperipc.Request{Op: helperipc.OpForwardBound, Name: "demo", Port: 22, ExpectedInstance: vm.Instance}); r.Error == "" {
		t.Fatal("an ordinary request was answered")
	}
}
