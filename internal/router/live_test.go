package router

import (
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"scuro/internal/proto"
)

// open starts a connect stream as vm and leaves it open. It returns the
// guest end after an ok reply.
func (h *harness) open(t *testing.T, vm string, req proto.ConnectRequest) net.Conn {
	t.Helper()
	guest, host := net.Pipe()
	go h.r.Handle(host, h.vms[vm])
	t.Cleanup(func() { guest.Close() })
	guest.SetDeadline(time.Now().Add(3 * time.Second))
	if err := proto.Write(guest, proto.TypeConnectRequest, req); err != nil {
		t.Fatal(err)
	}
	var rep proto.ConnectReply
	if err := proto.Read(guest, proto.TypeConnectReply, &rep); err != nil || rep.Code != proto.CodeOK {
		t.Fatalf("%+v: %s %v", req, rep.Code, err)
	}
	return guest
}

// alive reports whether an echo still makes it through the stream.
func alive(c net.Conn) bool {
	c.SetDeadline(time.Now().Add(time.Second))
	if _, err := c.Write([]byte("x")); err != nil {
		return false
	}
	_, err := io.ReadFull(c, make([]byte, 1))
	return err == nil
}

func TestRevalidateCutsOnlyWhatPolicyNoLongerAllows(t *testing.T) {
	h := newHarness(t)
	api := h.open(t, "agent", proto.ConnectRequest{Host: "api.example.com", Port: 443})
	cdn := h.open(t, "agent", proto.ConnectRequest{Host: "img.cdn.example.net", Port: 443})
	gpu := h.open(t, "agent", proto.ConnectRequest{VM: "gpu", Port: 8000})
	lit := h.open(t, "agent", proto.ConnectRequest{Host: "8.8.8.8", Port: 443})

	if n := h.r.Revalidate(); n != 0 {
		t.Fatalf("closed %d with no policy change", n)
	}
	// The agent loses api.example.com and the 8.8.8.0/24 range; the rest stays.
	np := mustPolicy(t, strings.NewReplacer(
		`{"host":"api.example.com","ports":[443],"access":"full"},`, "",
		`,
   {"cidr":"8.8.8.0/24","ports":[443],"access":"full"}`, "").Replace(agentPolicy))
	h.vms["agent"].SetPolicy(np)
	if n := h.r.Revalidate(); n != 2 {
		t.Errorf("closed %d streams, want 2", n)
	}
	if alive(api) || alive(lit) {
		t.Error("a stream the new policy denies is still open")
	}
	if !alive(cdn) || !alive(gpu) {
		t.Error("an allowed stream was closed")
	}
	// New connections follow the new policy too.
	if got := h.do(t, "agent", proto.ConnectRequest{Host: "api.example.com", Port: 443}); got != proto.CodeDenied {
		t.Errorf("new connect to removed host: %s", got)
	}

	// The callee stops listening: the VM-to-VM stream goes too.
	h.vms["gpu"].SetPolicy(mustPolicy(t, strings.Replace(gpuPolicy, `"from":["agent"]`, `"from":["other"]`, 1)))
	if n := h.r.Revalidate(); n != 1 || alive(gpu) {
		t.Errorf("closed %d; route still alive: %v", n, alive(gpu))
	}
}

func TestRevalidateCutsAHostServiceThatMoved(t *testing.T) {
	const doc = `{"version":1,"name":"ro","image":{"min_tier":"native"},"resources":{"vcpus":1,"memory_mib":64},"gpu":{"mode":"none"},
 "network":{"host_services":[{"port":8080,"address":"127.0.0.1"},{"port":8081,"address":"127.0.0.2"}],"connect_rate":{"per_second":100,"burst":100}}}`
	h := newHarness(t)
	h.vms["ro"] = &VM{Name: "ro", CID: 9, Policy: mustPolicy(t, doc)}
	h.r.DialHost = h.r.DialTCP
	moved := h.open(t, "ro", proto.ConnectRequest{Host: "host.scuro", Port: 8080})
	stays := h.open(t, "ro", proto.ConnectRequest{Host: "host.scuro", Port: 8081})
	h.vms["ro"].SetPolicy(mustPolicy(t, strings.Replace(doc, `"127.0.0.1"`, `"127.0.0.3"`, 1)))
	if n := h.r.Revalidate(); n != 1 || alive(moved) || !alive(stays) {
		t.Fatalf("closed %d streams", n)
	}
}

func TestDialWithoutAKeyChecksThatTheVMStillRuns(t *testing.T) {
	h := newHarness(t)
	running := true
	h.r.StillRunning = func(vm *VM) bool { return vm == h.vms["gpu"] && running }
	req := proto.ConnectRequest{VM: "gpu", Port: 8000}
	if got := h.do(t, "agent", req); got != proto.CodeOK {
		t.Fatalf("a running VM: %s", got)
	}
	running = false // it stopped, and another VM may hold its CID now
	if got := h.do(t, "agent", req); got != proto.CodeConnectFailed {
		t.Fatalf("a VM that stopped: %s", got)
	}
}
