package router

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"sync"
	"testing"
	"time"

	"scuro/internal/chansec"
	"scuro/internal/policy"
	"scuro/internal/proto"
)

func TestAdmissionBudgetsAreSharedAndReleased(t *testing.T) {
	h := newHarness(t)
	h.r.MaxConnections = 3
	h.r.MaxConnectionsPerVM = 2
	h.r.MaxHandshakes = 2
	h.r.MaxHandshakesPerVM = 1
	release, auth, ok := h.r.reserveAdmission(h.vms["agent"], true)
	if !ok {
		t.Fatal("first peer refused")
	}
	defer release()
	if _, _, ok := h.r.reserveAdmission(h.vms["agent"], true); ok {
		t.Fatal("peer exceeded authentication budget")
	}
	healthy, healthyAuth, ok := h.r.reserveAdmission(h.vms["gpu"], true)
	if !ok {
		t.Fatal("noisy peer starved another peer")
	}
	defer healthy()
	if _, _, ok := h.r.reserveAdmission(h.vms["other"], true); ok {
		t.Fatal("global authentication budget exceeded")
	}
	auth()
	auth()
	healthyAuth()
	next, _, ok := h.r.reserveAdmission(h.vms["agent"], true)
	if !ok {
		t.Fatal("completed authentication did not release capacity")
	}
	if _, _, ok := h.r.reserveAdmission(h.vms["other"], false); ok {
		t.Fatal("global connection budget exceeded")
	}
	next()
	next()
	release()
	healthy()
	h.r.admission.mu.Lock()
	defer h.r.admission.mu.Unlock()
	if h.r.admission.connections != 0 || h.r.admission.handshakes != 0 || len(h.r.admission.peers) != 0 {
		t.Fatal("admission capacity leaked")
	}
}

func TestServeCancelsAndJoinsOutstandingDial(t *testing.T) {
	h := newHarness(t)
	entered := make(chan struct{})
	h.r.DialTCP = func(ctx context.Context, _ netip.AddrPort) (net.Conn, error) {
		close(entered)
		<-ctx.Done()
		return nil, ctx.Err()
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	done := make(chan error, 1)
	go func() { done <- h.r.Serve(l, func(net.Conn) (uint32, bool) { return 3, true }) }()
	c, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := proto.Write(c, proto.TypeConnectRequest, proto.ConnectRequest{Host: "api.example.com", Port: 443}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("dial never began")
	}
	l.Close()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("listener closure did not cancel its dial/workers")
	}
	h.r.admission.mu.Lock()
	defer h.r.admission.mu.Unlock()
	if h.r.admission.connections != 0 {
		t.Fatal("connection seat leaked")
	}
}

func TestSlowAuthenticationDoesNotBlockHealthyPeer(t *testing.T) {
	h := newSecureHarness(t)
	h.vms["agent"].enroll(h.agentID.Public)
	h.vms["gpu"].enroll(h.gpuID.Public)
	h.r.MaxHandshakesPerVM = 1
	// Supply CID classification in accept order, standing in for
	// hypervisor-provided CIDs. Real TCP/TLS exercise the admission entrypoint.
	peers := make(chan uint32, 3)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	accepted := make(chan struct{}, 3)
	firstRead := make(chan struct{})
	observed := &observingListener{Listener: l, firstRead: firstRead}
	done := make(chan error, 1)
	go func() {
		done <- h.r.Serve(observed, func(net.Conn) (uint32, bool) { cid := <-peers; accepted <- struct{}{}; return cid, true })
	}()
	defer func() { l.Close(); <-done }()
	peers <- 3
	slow, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer slow.Close()
	<-accepted
	select {
	case <-firstRead:
	case <-time.After(3 * time.Second):
		t.Fatal("slow authentication never began")
	}
	peers <- 3
	excess, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	excess.SetReadDeadline(time.Now().Add(time.Second))
	var one [1]byte
	_, readErr := excess.Read(one[:])
	excess.Close()
	if readErr != io.EOF {
		t.Fatalf("extra unauthenticated connection was not refused immediately: %v", readErr)
	}
	peers <- 4
	good, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer good.Close()
	<-accepted
	tc, err := h.gpuID.Client(good, chansec.Exactly(h.routerID.Public), 2*time.Second)
	if err != nil {
		t.Fatalf("healthy authentication failed: %v", err)
	}
	defer tc.Close()
	if err := proto.Write(tc, proto.TypeConnectRequest, proto.ConnectRequest{Host: "denied.example", Port: 443}); err != nil {
		t.Fatal(err)
	}
	var reply proto.ConnectReply
	if err := proto.Read(tc, proto.TypeConnectReply, &reply); err != nil || reply.Code != proto.CodeDenied {
		t.Fatalf("healthy peer made no progress: %+v %v", reply, err)
	}
}

type observingListener struct {
	net.Listener
	firstRead chan struct{}
	used      bool
}

func (l *observingListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	if !l.used {
		l.used = true
		return &observedConn{Conn: c, read: l.firstRead}, nil
	}
	return c, nil
}

type observedConn struct {
	net.Conn
	read chan struct{}
	once sync.Once
}

func (c *observedConn) Read(p []byte) (int, error) {
	c.once.Do(func() { close(c.read) })
	return c.Conn.Read(p)
}

func TestPerVMConnectionBudget(t *testing.T) {
	h := newHarness(t)
	h.r.MaxConnectionsPerVM = 1
	release, _, ok := h.r.reserveAdmission(h.vms["agent"], false)
	if !ok {
		t.Fatal("first connection refused")
	}
	defer release()
	if _, _, ok := h.r.reserveAdmission(h.vms["agent"], false); ok {
		t.Fatal("per-VM connection limit exceeded")
	}
	other, _, ok := h.r.reserveAdmission(h.vms["gpu"], false)
	if !ok {
		t.Fatal("one peer consumed another peer's allowance")
	}
	other()
}

func TestListenersReleaseTimedOutAuthentication(t *testing.T) {
	for _, enroll := range []bool{false, true} {
		t.Run(strconv.FormatBool(enroll), func(t *testing.T) {
			h := newSecureHarness(t)
			h.vms["agent"].enroll(h.agentID.Public)
			h.r.RequestTimeout = 50 * time.Millisecond
			l, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer l.Close()
			done := make(chan error, 1)
			go func() { done <- h.r.serve(l, func(net.Conn) (uint32, bool) { return 3, true }, enroll) }()
			c, err := net.Dial("tcp", l.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			c.SetReadDeadline(time.Now().Add(3 * time.Second))
			var b [1]byte
			if _, err := c.Read(b[:]); err != io.EOF {
				t.Fatalf("timed-out authentication not closed: %v", err)
			}
			l.Close()
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			h.r.admission.mu.Lock()
			defer h.r.admission.mu.Unlock()
			if h.r.admission.connections != 0 || h.r.admission.handshakes != 0 {
				t.Fatal("authentication timeout leaked capacity")
			}
		})
	}
}

func TestServeShutdownInterruptsUpstreamResponseWait(t *testing.T) {
	h := newHarness(t)
	h.vms["agent"].Policy.Network.Egress[0].Access = policy.AccessReadOnly
	entered := make(chan struct{})
	upDone := make(chan struct{})
	h.r.DialTCP = func(context.Context, netip.AddrPort) (net.Conn, error) {
		a, b := net.Pipe()
		go func() {
			defer close(upDone)
			defer b.Close()
			req, err := http.ReadRequest(bufio.NewReader(b))
			if err != nil {
				return
			}
			req.Body.Close()
			close(entered)
			var data [1]byte
			b.Read(data[:])
		}()
		return a, nil
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	done := make(chan error, 1)
	go func() { done <- h.r.Serve(l, func(net.Conn) (uint32, bool) { return 3, true }) }()
	c, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := proto.Write(c, proto.TypeConnectRequest, proto.ConnectRequest{Host: "api.example.com", Port: 443}); err != nil {
		t.Fatal(err)
	}
	var reply proto.ConnectReply
	if err := proto.Read(c, proto.TypeConnectReply, &reply); err != nil || reply.Code != proto.CodeOK {
		t.Fatalf("connect: %+v %v", reply, err)
	}
	if _, err := io.WriteString(c, "GET / HTTP/1.1\r\nHost: api.example.com\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("request did not reach upstream")
	}
	l.Close()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("shutdown waited for upstream header timeout")
	}
	select {
	case <-upDone:
	case <-time.After(3 * time.Second):
		t.Fatal("upstream socket retained")
	}
}
