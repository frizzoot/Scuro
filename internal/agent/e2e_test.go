package agent

import (
	"bytes"
	"io"
	"net"
	"os"
	"sync"
	"testing"
	"time"

	"scuro/internal/channelkey"
	"scuro/internal/chansec"
	"scuro/internal/proto"
	"scuro/internal/vsock"
)

func peerFor(t *testing.T, ca *chansec.PeerCA, name string) *chansec.Peer {
	t.Helper()
	disk, err := ca.Issue(name)
	if err != nil {
		t.Fatal(err)
	}
	p, err := chansec.ParsePeerDisk(disk.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// target starts ServeInbound for a VM with identity peer (nil: none) and an
// echo service, and returns the inbound address and the echo port.
func target(t *testing.T, peer *chansec.Peer) (string, int) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go ServeInbound(l, func(net.Conn) uint32 { return vsock.CIDHost }, nil, peer, nil)
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { echo.Close() })
	go func() {
		for {
			c, err := echo.Accept()
			if err != nil {
				return
			}
			go func() { io.Copy(c, c); c.Close() }()
		}
	}()
	return l.Addr().String(), echo.Addr().(*net.TCPAddr).Port
}

// tap is a router that approves every request, connects it to addr with
// the given header source, splices, and records every byte it forwards.
type tap struct {
	addr, from string
	port       int
	// replyCross and hdrCross are the certificates a router between paired
	// hosts would hand the caller and the called VM.
	replyCross, hdrCross []byte
	mu                   sync.Mutex
	seen                 bytes.Buffer
}

type recorder struct {
	t *tap
	w io.Writer
}

func (r recorder) Write(b []byte) (int, error) {
	r.t.mu.Lock()
	r.t.seen.Write(b)
	r.t.mu.Unlock()
	return r.w.Write(b)
}

func (tp *tap) dial(t *testing.T) func() (net.Conn, error) {
	return func() (net.Conn, error) {
		guest, router := tcpPair(t)
		go func() {
			var req proto.ConnectRequest
			if proto.Read(router, proto.TypeConnectRequest, &req) != nil {
				return
			}
			out, err := net.Dial("tcp", tp.addr)
			if err != nil {
				return
			}
			defer out.Close()
			proto.Write(out, proto.TypeInboundHeader, proto.InboundHeader{From: tp.from, Port: tp.port, Cross: tp.hdrCross})
			proto.Write(router, proto.TypeConnectReply, proto.ConnectReply{Code: proto.CodeOK, Cross: tp.replyCross})
			done := make(chan struct{}, 2)
			go func() { io.Copy(recorder{tp, out}, router); done <- struct{}{} }()
			go func() { io.Copy(recorder{tp, router}, out); done <- struct{}{} }()
			<-done
			router.Close()
		}()
		return guest, nil
	}
}

// roundTrip sends secret from a VM with identity peer to name.scuro through
// the tap and reports whether it came back.
func roundTrip(t *testing.T, tp *tap, peer *chansec.Peer, name string, secret []byte) bool {
	t.Helper()
	c, err := RouterUpstream(tp.dial(t), peer)(name+VMDomain, 8000)
	if err != nil {
		return false
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Write(secret); err != nil {
		return false
	}
	buf := make([]byte, len(secret))
	_, err = io.ReadFull(c, buf)
	return err == nil && bytes.Equal(buf, secret)
}

func TestEndToEndRouterSeesOnlyCiphertext(t *testing.T) {
	ca, _ := chansec.NewPeerCA()
	addr, port := target(t, peerFor(t, ca, "gpu-llm-server"))
	tp := &tap{addr: addr, from: "pi-box", port: port}
	secret := []byte("TOP-SECRET-PROMPT: the launch codes are 0000")
	if !roundTrip(t, tp, peerFor(t, ca, "pi-box"), "gpu-llm-server", secret) {
		t.Fatal("end-to-end round trip failed")
	}
	tp.mu.Lock()
	defer tp.mu.Unlock()
	if tp.seen.Len() == 0 {
		t.Fatal("tap saw nothing")
	}
	if bytes.Contains(tp.seen.Bytes(), []byte("TOP-SECRET")) {
		t.Fatal("the router saw plaintext")
	}
}

func TestEndToEndRouterCannotSwapPeers(t *testing.T) {
	ca, _ := chansec.NewPeerCA()
	pi := peerFor(t, ca, "pi-box")

	// The router connects pi-box to a different VM than it asked for.
	addr, port := target(t, peerFor(t, ca, "other"))
	if roundTrip(t, &tap{addr: addr, from: "pi-box", port: port}, pi, "gpu-llm-server", []byte("x")) {
		t.Error("client accepted the wrong VM")
	}
	// The router tells the target the stream is from someone else.
	addr, port = target(t, peerFor(t, ca, "gpu-llm-server"))
	if roundTrip(t, &tap{addr: addr, from: "trusted-admin", port: port}, pi, "gpu-llm-server", []byte("x")) {
		t.Error("target accepted a source the router lied about")
	}
	// The router minted its own CA and poses as gpu-llm-server.
	evil, _ := chansec.NewPeerCA()
	addr, port = target(t, peerFor(t, evil, "gpu-llm-server"))
	if roundTrip(t, &tap{addr: addr, from: "pi-box", port: port}, pi, "gpu-llm-server", []byte("x")) {
		t.Error("client accepted a certificate the helper did not issue")
	}
}

func TestEndToEndRefusesPlaintextPeer(t *testing.T) {
	ca, _ := chansec.NewPeerCA()
	addr, port := target(t, peerFor(t, ca, "gpu-llm-server"))
	// An agent without an identity (an old image) sends plain text.
	if roundTrip(t, &tap{addr: addr, from: "pi-box", port: port}, nil, "gpu-llm-server", []byte("hello")) {
		t.Error("end-to-end target accepted a plaintext stream")
	}
	// Both off: plain text, as before.
	addr, port = target(t, nil)
	if !roundTrip(t, &tap{addr: addr, from: "pi-box", port: port}, nil, "gpu-llm-server", []byte("hello")) {
		t.Error("plaintext round trip failed")
	}
}

func TestEndToEndHostStreamsNotWrapped(t *testing.T) {
	ca, _ := chansec.NewPeerCA()
	addr, port := target(t, peerFor(t, ca, "gpu-llm-server"))
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	proto.Write(c, proto.TypeInboundHeader, proto.InboundHeader{From: "host", Port: port})
	c.Write([]byte("hi"))
	buf := make([]byte, 2)
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "hi" {
		t.Errorf("scuro forward stream: %q %v", buf, err)
	}
}

func TestParseEndToEnd(t *testing.T) {
	if !ParseEndToEnd("console=ttyS0 scuro.e2e=on ro") || ParseEndToEnd("console=ttyS0 ro") || ParseEndToEnd("scuro.e2e=off") {
		t.Error("ParseEndToEnd")
	}
}

func TestLoadPeer(t *testing.T) {
	ca, _ := chansec.NewPeerCA()
	buf, _ := ca.Issue("vm")
	disk := buf.Bytes()
	f := t.TempDir() + "/peer.img"
	if err := writeFile(f, disk); err != nil {
		t.Fatal(err)
	}
	if p, err := LoadPeer(f); err != nil || p.Name != "vm" {
		t.Fatalf("LoadPeer: %v", err)
	}
	if err := writeFile(f, disk[:100]); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPeer(f); err == nil {
		t.Error("short disk accepted")
	}
}

func writeFile(p string, b []byte) error { return os.WriteFile(p, b, 0o600) }

// remoteVM makes the end-to-end identity of the VM called name by the helper of
// ca, and returns it with its public key.
func remoteVM(t *testing.T, ca *chansec.PeerCA, name string) (*chansec.Peer, channelkey.PublicKey) {
	t.Helper()
	disk, err := ca.Issue(name)
	if err != nil {
		t.Fatal(err)
	}
	p, err := chansec.ParsePeerDisk(disk.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	pub, err := chansec.PeerDiskPublic(disk.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	return p, pub
}

func TestEndToEndAcrossHosts(t *testing.T) {
	caA, _ := chansec.NewPeerCA() // host A, "a" to host B and "lab" to itself
	caB, _ := chansec.NewPeerCA()
	app, appKey := remoteVM(t, caA, "app")
	web, webKey := remoteVM(t, caB, "web")
	// What each host's helper makes of the other host's statement.
	forCaller, err := caA.IssueCross("web", "lab", webKey, time.Now().Unix())
	if err != nil {
		t.Fatal(err)
	}
	forCallee, err := caB.IssueCross("app", "a", appKey, time.Now().Unix())
	if err != nil {
		t.Fatal(err)
	}
	serve := func(p *chansec.Peer) (string, int) { return target(t, p) }

	addr, port := serve(web)
	tp := &tap{addr: addr, from: "app.a", port: port, replyCross: forCaller, hdrCross: forCallee}
	secret := []byte("TOP-SECRET-PROMPT across hosts")
	if !roundTrip(t, tp, app, "web.lab", secret) {
		t.Fatal("round trip across hosts failed")
	}
	tp.mu.Lock()
	if bytes.Contains(tp.seen.Bytes(), secret) {
		t.Error("a router saw plaintext")
	}
	tp.mu.Unlock()

	evil, _ := chansec.NewPeerCA()
	_, otherKey := remoteVM(t, caB, "web2")
	wrongKey, _ := evil.IssueCross("web", "lab", webKey, time.Now().Unix())
	wrongPeerName, _ := caA.IssueCross("web", "other", webKey, time.Now().Unix())
	wrongVM, _ := caA.IssueCross("web", "lab", otherKey, time.Now().Unix())
	calleeWrongName, _ := caB.IssueCross("app", "c", appKey, time.Now().Unix())
	for name, tc := range map[string]struct {
		from                    string
		replyCross, headerCross []byte
	}{
		"caller got no certificate":           {"app.a", nil, forCallee},
		"called VM got no certificate":        {"app.a", forCaller, nil},
		"certificate from another CA":         {"app.a", wrongKey, forCallee},
		"certificate for another host name":   {"app.a", wrongPeerName, forCallee},
		"certificate for another VM's key":    {"app.a", wrongVM, forCallee},
		"called VM told another host name":    {"app.a", forCaller, calleeWrongName},
		"called VM told a local name":         {"app", forCaller, forCallee},
		"caller's certificate for the callee": {"app.a", forCallee, forCallee},
	} {
		addr, port := serve(web)
		tp := &tap{addr: addr, from: tc.from, port: port, replyCross: tc.replyCross, hdrCross: tc.headerCross}
		if roundTrip(t, tp, app, "web.lab", []byte("x")) {
			t.Errorf("%s: the stream went through", name)
		}
	}
	// An agent with no end-to-end identity never sends plain text to a remote
	// name that is end-to-end, and a plain target refuses the session.
	addr, port = serve(web)
	if roundTrip(t, &tap{addr: addr, from: "app.a", port: port, replyCross: forCaller, hdrCross: forCallee}, nil, "web.lab", []byte("x")) {
		t.Error("plain caller reached an end-to-end VM")
	}
}
