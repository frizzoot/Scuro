package agent

import (
	"bytes"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"scuro/internal/chansec"
	"scuro/internal/proto"
	"scuro/internal/vsock"
)

func TestParseTrust(t *testing.T) {
	id, err := chansec.NewIdentity("router.scuro")
	if err != nil {
		t.Fatal(err)
	}
	key := chansec.EncodePin(id.Public)
	k, err := ParseTrust("console=ttyS0 scuro.trust=" + key + " ro")
	if err != nil || !bytes.Equal(k, chansec.PinKey(id.Public)) {
		t.Fatalf("got %v %v", k, err)
	}
	if k, err := ParseTrust("console=ttyS0 ro"); k != nil || err != nil {
		t.Errorf("no key: %v %v", k, err)
	}
	for _, bad := range []string{"scuro.trust=AAAA", "scuro.trust=" + key + " scuro.trust=" + key, "scuro.trust="} {
		if _, err := ParseTrust(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

// inbound starts ServeInbound with a secure channel pinned to router, on a
// TCP listener standing in for vsock, plus a local echo port for the header to
// name. It returns the listener address and the echo port.
func inbound(t *testing.T, router *chansec.Identity) (string, int) {
	t.Helper()
	ch, err := NewChannel(chansec.PinKey(router.Public))
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go ServeInbound(l, func(net.Conn) uint32 { return vsock.CIDHost }, ch, nil, nil)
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

func TestServeInboundRequiresRouterKey(t *testing.T) {
	router, _ := chansec.NewIdentity("router.scuro")
	addr, port := inbound(t, router)

	// Before secure channels, any host user could do exactly this in plaintext.
	raw, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	raw.SetDeadline(time.Now().Add(2 * time.Second))
	proto.Write(raw, proto.TypeInboundHeader, proto.InboundHeader{From: "host", Port: port})
	raw.Write([]byte("hi"))
	if n, _ := io.ReadFull(raw, make([]byte, 2)); n == 2 {
		t.Error("plaintext stream reached the port")
	}
	raw.Close()

	try := func(id *chansec.Identity) bool {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		tc, err := id.Client(c, chansec.AnyKey, 2*time.Second)
		if err != nil {
			return false
		}
		tc.SetDeadline(time.Now().Add(2 * time.Second))
		if proto.Write(tc, proto.TypeInboundHeader, proto.InboundHeader{From: "agent", Port: port}) != nil {
			return false
		}
		tc.Write([]byte("hi"))
		buf := make([]byte, 2)
		_, err = io.ReadFull(tc, buf)
		return err == nil && string(buf) == "hi"
	}
	stranger, _ := chansec.NewIdentity("router.scuro")
	if try(stranger) {
		t.Error("a key other than the router's reached the port")
	}
	if !try(router) {
		t.Error("the router's key could not reach the port")
	}
}

func TestInboundPortCheck(t *testing.T) {
	router, err := chansec.NewIdentity("router.scuro")
	if err != nil {
		t.Fatal(err)
	}
	addr, openPort := inbound(t, router)
	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedPort := closed.Addr().(*net.TCPAddr).Port
	closed.Close()
	for _, tt := range []struct {
		port int
		code string
	}{{openPort, proto.CodeOK}, {closedPort, proto.CodeServiceUnavailable}} {
		raw, err := net.DialTimeout("tcp", addr, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer raw.Close()
		conn, err := router.Client(raw, chansec.AnyKey, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(2 * time.Second))
		header := proto.InboundHeader{From: "host", ProbePort: tt.port}
		if err := proto.Write(conn, proto.TypeInboundHeader, header); err != nil {
			t.Fatal(err)
		}
		var reply proto.ConnectReply
		if err := proto.Read(conn, proto.TypeProbeReply, &reply); err != nil || reply.Code != tt.code {
			t.Fatalf("port %d: response %+v, error %v, want %s", tt.port, reply, err, tt.code)
		}
	}
}

func TestEnrollRetriesThenSucceeds(t *testing.T) {
	router, _ := chansec.NewIdentity("router.scuro")
	ch, _ := NewChannel(chansec.PinKey(router.Public))
	tries := 0
	dial := func() (net.Conn, error) {
		tries++
		n := tries
		a, b := tcpPair(t)
		go func() {
			if n < 3 {
				b.Close() // VM not registered yet
				return
			}
			tc, err := router.Server(b, chansec.AnyKey, 2*time.Second)
			if err != nil {
				return
			}
			proto.Write(tc, proto.TypeEnrollReply, proto.ConnectReply{Code: proto.CodeOK})
			tc.Close()
		}()
		return a, nil
	}
	if err := ch.Enroll(dial, 5*time.Second); err != nil {
		t.Fatal(err)
	}
	if tries != 3 {
		t.Errorf("tries = %d", tries)
	}
	// A refusal is final: retrying cannot change a pinned key.
	denied := func() (net.Conn, error) {
		a, b := tcpPair(t)
		go func() {
			tc, err := router.Server(b, chansec.AnyKey, 2*time.Second)
			if err == nil {
				proto.Write(tc, proto.TypeEnrollReply, proto.ConnectReply{Code: proto.CodeDenied})
				tc.Close()
			}
		}()
		return a, nil
	}
	start := time.Now()
	if err := ch.Enroll(denied, 5*time.Second); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Errorf("got %v", err)
	}
	if time.Since(start) > 2*time.Second {
		t.Error("kept retrying after a refusal")
	}
}

// tcpPair is a buffered connection pair, as vsock is; net.Pipe would make two
// sides that both write a close_notify wait on each other.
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
