package router

import (
	"context"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"scuro/internal/proto"
)

const hostAndVMPolicy = `{"version":1,"name":"gpu","image":{"min_tier":"native"},"resources":{"vcpus":1,"memory_mib":64},"gpu":{"mode":"none"},"network":{"listen":[{"port":22,"from":["host"]},{"port":8000,"from":["host","agent"]}]}}`

// oneBlocked is a harness with two VMs of one owner and a third VM, where the
// instance in the returned value is blocked.
func oneBlocked(t *testing.T) (*harness, *atomic.Value) {
	h := newHarness(t)
	for name, v := range h.vms {
		v.Owner, v.Instance = 1000, "i-"+name
	}
	h.vms["gpu"].SetPolicy(mustPolicy(t, hostAndVMPolicy))
	h.vms["other"].SetPolicy(mustPolicy(t, `{"version":1,"name":"other","image":{"min_tier":"native"},"resources":{"vcpus":1,"memory_mib":64},"gpu":{"mode":"none"},"network":{"egress":[{"host":"api.example.com","ports":[443],"access":"full"}]}}`))
	h.r.DialVM = func(context.Context, uint32) (net.Conn, error) {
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
	var blocked atomic.Value
	blocked.Store("")
	h.r.VMBlocked = func(instance string) bool { return instance == blocked.Load() }
	return h, &blocked
}

// openFromHost opens a stream from this host that stays open until it is cut.
func openFromHost(t *testing.T, h *harness, port int, login bool) (code string, g net.Conn, done <-chan struct{}) {
	t.Helper()
	g, c := net.Pipe()
	t.Cleanup(func() { g.Close() })
	g.SetDeadline(time.Now().Add(3 * time.Second))
	codes, end := make(chan string, 1), make(chan struct{})
	go func() {
		defer close(end)
		defer c.Close()
		h.r.ServeHostInstance(c, "gpu", "i-gpu", port, false, login, func(code string) error { codes <- code; return nil })
	}()
	select {
	case code = <-codes:
	case <-time.After(3 * time.Second):
		t.Fatal("no reply")
	}
	if code != proto.CodeOK {
		waitControlDone(t, end) // until then, a refused stream counts as open
	}
	return code, g, end
}

func answers(c net.Conn) bool {
	if _, err := c.Write([]byte("ok")); err != nil {
		return false
	}
	_, err := io.ReadFull(c, make([]byte, 2))
	return err == nil
}

// The block of one VM cuts the traffic of that VM in both directions. The other
// VMs of its owner keep theirs.
func TestVMBlockCutsOnlyThatVM(t *testing.T) {
	internet := proto.ConnectRequest{Host: "api.example.com", Port: 443}
	route := proto.ConnectRequest{VM: "gpu", Port: 8000}
	for _, target := range []string{"agent", "gpu"} {
		t.Run(target, func(t *testing.T) {
			h, blocked := oneBlocked(t)
			out, outDone := openControlled(t, h, internet)
			to, toDone := openControlled(t, h, route)
			blocked.Store("i-" + target)
			want := map[string]int{"agent": 2, "gpu": 1}[target]
			if n := h.r.CutBlocked(); n != want {
				t.Errorf("cut %d streams, want %d", n, want)
			}
			waitControlDone(t, toDone)
			if answers(to) {
				t.Error("the route to or from the blocked VM goes on")
			}
			if target == "agent" {
				waitControlDone(t, outDone)
			} else if !answers(out) {
				t.Error("the internet stream of another VM was cut")
			}
			if code := h.do(t, "agent", route); code != proto.CodeDenied {
				t.Errorf("new route: %s", code)
			}
			if code := h.do(t, "agent", internet); (code == proto.CodeDenied) != (target == "agent") {
				t.Errorf("new internet stream of agent: %s", code)
			}
			if code := h.do(t, "other", internet); code != proto.CodeOK {
				t.Errorf("another VM of the same owner: %s", code)
			}
			// A new boot under the same name does not take the block over.
			h.vms[target].Instance = "i-next"
			if code := h.do(t, "agent", route); code != proto.CodeOK {
				t.Errorf("the next boot: %s", code)
			}
		})
	}
}

// A login and a command from this host go on during the block of one VM. A
// forward does not, also to the port of SSH. The block of a user or the host
// ends all of them.
func TestVMBlockLeavesLoginsAndCommands(t *testing.T) {
	h, blocked := oneBlocked(t)
	var all atomic.Bool
	h.r.TrafficBlocked = func(int) bool { return all.Load() }
	_, login, loginDone := openFromHost(t, h, 22, true)
	_, forward, forwardDone := openFromHost(t, h, 22, false)
	blocked.Store("i-gpu")
	if n := h.r.CutBlocked(); n != 1 {
		t.Errorf("cut %d streams, want the forward alone", n)
	}
	waitControlDone(t, forwardDone)
	if answers(forward) || !answers(login) {
		t.Error("the block must end the forward and leave the login")
	}
	if code, _, _ := openFromHost(t, h, 22, false); code != proto.CodeDenied {
		t.Errorf("new forward: %s", code)
	}
	code, second, secondDone := openFromHost(t, h, 22, true)
	if code != proto.CodeOK || !answers(second) {
		t.Errorf("new login: %s", code)
	}
	// The policy still applies to a login.
	if code, _, _ := openFromHost(t, h, 2222, true); code != proto.CodeDenied {
		t.Errorf("a login on a port that the policy does not open: %s", code)
	}
	all.Store(true)
	if n := h.r.CutBlocked(); n != 2 {
		t.Errorf("cut %d streams, want both logins", n)
	}
	waitControlDone(t, loginDone)
	waitControlDone(t, secondDone)
	if code, _, _ := openFromHost(t, h, 22, true); code != proto.CodeDenied {
		t.Errorf("login during a stronger block: %s", code)
	}
	all.Store(false)
	blocked.Store("i-job")
	v := execVM(t, "job", true)
	v.Instance = "i-job"
	h.vms["job"] = v
	a, b := net.Pipe()
	defer a.Close()
	go io.Copy(io.Discard, a)
	dialed := false
	h.r.DialVM = func(context.Context, uint32) (net.Conn, error) { dialed = true; return nil, io.EOF }
	h.r.ServeHostExec(b, "job", "i-job", proto.ExecRequest{Argv: []string{"true"}}, func(string, string) error { return nil })
	if !dialed {
		t.Error("the block of one VM refused a command")
	}
}

// Streams that open while the block starts are refused or cut: none of them
// stays open.
func TestVMBlockDuringConcurrentDials(t *testing.T) {
	h, blocked := oneBlocked(t)
	entered := make(chan struct{}, 32)
	dial := h.r.DialVM
	h.r.DialVM = func(ctx context.Context, cid uint32) (net.Conn, error) { entered <- struct{}{}; return dial(ctx, cid) }
	var wg sync.WaitGroup
	for i := range 32 {
		g, c := net.Pipe()
		t.Cleanup(func() { g.Close() })
		go io.Copy(io.Discard, g)
		wg.Go(func() {
			defer c.Close()
			h.r.ServeHostInstance(c, "gpu", "i-gpu", []int{22, 8000}[i%2], false, false, func(string) error { return nil })
		})
	}
	<-entered
	blocked.Store("i-gpu")
	h.r.CutBlocked()
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	waitControlDone(t, done)
}

// A paired host cannot reach a blocked VM.
func TestVMBlockRefusesPairedHosts(t *testing.T) {
	var on atomic.Bool
	a, app, _ := twoHostsE2E(t, remoteCallee, false, func(b *Router) {
		b.VMBlocked = func(string) bool { return on.Load() }
	})
	code, c := askRemote(t, a, app, "web.b", 80)
	if code != proto.CodeOK {
		t.Fatalf("before the block: %s", code)
	}
	c.Close()
	on.Store(true)
	if code, _ := askRemote(t, a, app, "web.b", 80); code != proto.CodeDenied {
		t.Errorf("during the block: %s", code)
	}
}
