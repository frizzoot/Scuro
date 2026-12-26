package router

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	"scuro/internal/channelkey"
	"scuro/internal/chansec"
	"scuro/internal/proto"
)

func tcpPair(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	ch := make(chan net.Conn, 1)
	go func() { c, _ := l.Accept(); ch <- c }()
	a, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	b := <-ch
	t.Cleanup(func() { a.Close(); b.Close() })
	return a, b
}

func newID(t *testing.T) *chansec.Identity {
	t.Helper()
	id, err := chansec.NewIdentity("test.scuro")
	if err != nil {
		t.Fatal(err)
	}
	return id
}

type secureHarness struct {
	*harness
	routerID, agentID, gpuID *chansec.Identity
	inbound                  chan proto.InboundHeader
}

// newSecureHarness makes "agent" and "gpu" secure VMs. The gpu guest side
// checks the router's key, reads the header and echoes.
func newSecureHarness(t *testing.T) *secureHarness {
	h := &secureHarness{harness: newHarness(t), routerID: newID(t), agentID: newID(t), gpuID: newID(t),
		inbound: make(chan proto.InboundHeader, 4)}
	h.r.ID = h.routerID
	h.vms["agent"].Secure = true
	h.vms["gpu"].Secure = true
	h.r.DialVM = func(ctx context.Context, cid uint32) (net.Conn, error) {
		a, b := tcpPair(t)
		go func() {
			tc, err := h.gpuID.Server(b, chansec.Exactly(h.routerID.Public), 2*time.Second)
			if err != nil {
				return
			}
			defer tc.Close()
			var hdr proto.InboundHeader
			if proto.Read(tc, proto.TypeInboundHeader, &hdr) != nil {
				return
			}
			h.inbound <- hdr
			io.Copy(tc, tc)
		}()
		return a, nil
	}
	return h
}

// enroll runs one enrollment as vm with key id and returns the reply code.
func (h *secureHarness) enroll(t *testing.T, vm string, id *chansec.Identity) string {
	t.Helper()
	g, r := tcpPair(t)
	go h.r.Enroll(r, h.vms[vm])
	tc, err := id.Client(g, chansec.Exactly(h.routerID.Public), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer tc.Close()
	var rep proto.ConnectReply
	if err := proto.Read(tc, proto.TypeEnrollReply, &rep); err != nil {
		t.Fatal(err)
	}
	return rep.Code
}

// connect opens a connect stream as vm with key id and sends req. It returns
// the reply code, or "" if the router refused the handshake.
func (h *secureHarness) connect(t *testing.T, vm string, id *chansec.Identity, req proto.ConnectRequest) string {
	t.Helper()
	g, r := tcpPair(t)
	go h.r.accept(r, h.vms[vm])
	tc, err := id.Client(g, chansec.Exactly(h.routerID.Public), 2*time.Second)
	if err != nil {
		return ""
	}
	defer tc.Close()
	tc.SetDeadline(time.Now().Add(3 * time.Second))
	if err := proto.Write(tc, proto.TypeConnectRequest, req); err != nil {
		return ""
	}
	var rep proto.ConnectReply
	if err := proto.Read(tc, proto.TypeConnectReply, &rep); err != nil {
		return "" // TLS 1.3: a refused client cert shows up on first read
	}
	if rep.Code == proto.CodeOK {
		tc.Write([]byte("hi"))
		buf := make([]byte, 2)
		if _, err := io.ReadFull(tc, buf); err != nil || string(buf) != "hi" {
			t.Fatalf("echo through secure splice failed: %q %v", buf, err)
		}
	}
	return rep.Code
}

func TestSecureVMToVM(t *testing.T) {
	h := newSecureHarness(t)
	toGPU := proto.ConnectRequest{VM: "gpu", Port: 8000}

	if got := h.connect(t, "agent", h.agentID, toGPU); got != "" {
		t.Fatalf("unenrolled VM got %q", got)
	}
	if got := h.enroll(t, "agent", h.agentID); got != proto.CodeOK {
		t.Fatalf("enroll: %s", got)
	}
	// gpu has not enrolled: the router cannot check it, so it won't dial it.
	if got := h.connect(t, "agent", h.agentID, toGPU); got != proto.CodeConnectFailed {
		t.Fatalf("route to unenrolled VM: %s", got)
	}
	if got := h.enroll(t, "gpu", h.gpuID); got != proto.CodeOK {
		t.Fatalf("enroll gpu: %s", got)
	}
	if got := h.connect(t, "agent", h.agentID, toGPU); got != proto.CodeOK {
		t.Fatalf("secure route: %s", got)
	}
	if hdr := <-h.inbound; hdr.From != "agent" || hdr.Port != 8000 {
		t.Errorf("callee told %+v", hdr)
	}
	// Policy still applies on a secure channel.
	if got := h.connect(t, "agent", h.agentID, proto.ConnectRequest{VM: "gpu", Port: 22}); got != proto.CodeDenied {
		t.Errorf("unlisted port: %s", got)
	}
}

func TestEnrollPinsFirstKey(t *testing.T) {
	h := newSecureHarness(t)
	if got := h.enroll(t, "agent", h.agentID); got != proto.CodeOK {
		t.Fatalf("enroll: %s", got)
	}
	if got := h.enroll(t, "agent", h.agentID); got != proto.CodeOK {
		t.Errorf("same key again: %s", got)
	}
	// Say a workload gained root in the guest after boot and made its own key.
	thief := newID(t)
	if got := h.enroll(t, "agent", thief); got != proto.CodeDenied {
		t.Errorf("second key: %s", got)
	}
	if got := h.connect(t, "agent", thief, proto.ConnectRequest{Host: "api.example.com", Port: 443}); got != "" {
		t.Errorf("connect with the other key: %q", got)
	}
	if got := h.connect(t, "agent", h.agentID, proto.ConnectRequest{Host: "api.example.com", Port: 443}); got != proto.CodeOK {
		t.Errorf("connect with the pinned key: %s", got)
	}
}

func TestSecureDialChecksCalleeKey(t *testing.T) {
	h := newSecureHarness(t)
	h.enroll(t, "agent", h.agentID)
	// The gpu VM enrolled one key, but whatever answers on its port holds
	// another: the router must not hand it the stream.
	h.enroll(t, "gpu", newID(t))
	if got := h.connect(t, "agent", h.agentID, proto.ConnectRequest{VM: "gpu", Port: 8000}); got != proto.CodeConnectFailed {
		t.Errorf("got %s", got)
	}
}

func TestChannelState(t *testing.T) {
	v := &VM{Name: "x"}
	if v.Channel() != "plaintext" {
		t.Error(v.Channel())
	}
	v.Secure = true
	if v.Channel() != "waiting" {
		t.Error(v.Channel())
	}
	if v.enroll(channelkey.PublicKey{1, 2}) {
		t.Error("enrolled a short key")
	}
	v.enroll(newID(t).Public)
	if v.Channel() != "secure" {
		t.Error(v.Channel())
	}
}
