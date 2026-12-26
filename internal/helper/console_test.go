package helper

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"scuro/internal/helperipc"
	"scuro/internal/proto"
)

func unixPair(t *testing.T) (client net.Conn, server *net.UnixConn) {
	t.Helper()
	l, err := net.Listen("unix", filepath.Join(t.TempDir(), "p"))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	ch := make(chan net.Conn, 1)
	go func() { c, _ := l.Accept(); ch <- c }()
	c, err := net.Dial("unix", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	s := <-ch
	t.Cleanup(func() { c.Close(); s.Close() })
	return c, s.(*net.UnixConn)
}

func consoleReply(t *testing.T, s *Server, req helperipc.Request) (net.Conn, helperipc.Response) {
	t.Helper()
	cli, srv := unixPair(t)
	go func() { s.serveConsole(srv, req); srv.Close() }()
	var resp helperipc.Response
	cli.SetDeadline(time.Now().Add(3 * time.Second))
	if err := proto.ReadMax(cli, helperipc.TypeResponse, &resp, helperipc.MaxFrame); err != nil {
		t.Fatal(err)
	}
	return cli, resp
}

func TestConsoleRefusals(t *testing.T) {
	s := testServer(t)
	s.vms["plain"] = &running{ready: true, info: helperipc.VMInfo{Name: "plain"}}
	for name, tc := range map[string]struct {
		req  helperipc.Request
		want string
	}{
		"not running": {helperipc.Request{Op: helperipc.OpConsole, Name: "nope"}, "not running"},
		"no console":  {helperipc.Request{Op: helperipc.OpConsole, Name: "plain"}, "no interactive console"},
		"extra field": {helperipc.Request{Op: helperipc.OpConsole, Name: "plain", Port: 1}, "unexpected fields"},
		"no name":     {helperipc.Request{Op: helperipc.OpConsole}, "not running"},
	} {
		cli, resp := consoleReply(t, s, tc.req)
		cli.Close()
		if !strings.Contains(resp.Error, tc.want) {
			t.Errorf("%s: %+v", name, resp)
		}
	}
	// Do never serves it: it needs a stream.
	if r := s.Do(helperipc.Request{Op: helperipc.OpConsole, Name: "plain"}); r.Error == "" {
		t.Error("Do accepted the console op")
	}
}

func TestConsoleStreamsAndAllowsOneClient(t *testing.T) {
	s := testServer(t)
	sock := filepath.Join(t.TempDir(), "console.sock")
	l, err := net.Listen("unix", sock) // stands in for QEMU's console chardev
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	guest := make(chan net.Conn, 1)
	go func() { c, _ := l.Accept(); guest <- c }()
	s.vms["vm"] = &running{consoleSock: sock, uid: os.Getuid(), ready: true, info: helperipc.VMInfo{Name: "vm"}}
	req := helperipc.Request{Op: helperipc.OpConsole, Name: "vm"}

	cli, resp := consoleReply(t, s, req)
	defer cli.Close()
	if resp.Error != "" {
		t.Fatal(resp.Error)
	}
	g := <-guest
	defer g.Close()
	g.Write([]byte("debian login: "))
	buf := make([]byte, 32)
	n, err := cli.Read(buf)
	if err != nil || string(buf[:n]) != "debian login: " {
		t.Fatalf("read %q %v", buf[:n], err)
	}
	cli.Write([]byte("root\r"))
	g.SetDeadline(time.Now().Add(3 * time.Second))
	n, err = g.Read(buf)
	if err != nil || string(buf[:n]) != "root\r" {
		t.Fatalf("guest read %q %v", buf[:n], err)
	}

	// A second client is turned away while the first is attached.
	cli2, resp2 := consoleReply(t, s, req)
	cli2.Close()
	if !strings.Contains(resp2.Error, "already open") {
		t.Errorf("second client: %+v", resp2)
	}

	// The guest ending ends the session, and then the console is free again.
	g.Close()
	cli.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := cli.Read(buf); err == nil {
		t.Error("session stayed open after the guest ended")
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		s.mu.Lock()
		busy := s.vms["vm"].consoleBusy
		s.mu.Unlock()
		if !busy {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("console stayed claimed")
		}
		time.Sleep(5 * time.Millisecond)
	}
}
