package daemon

import (
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"scuro/internal/helperipc"
	"scuro/internal/proto"
)

// streamHelper is a lifeHelper that can also open the console stream.
type streamHelper struct {
	*lifeHelper
	opened []helperipc.Request
	guest  net.Conn // the far end handed to the daemon
}

func (s *streamHelper) Open(req helperipc.Request) (net.Conn, *helperipc.Response, error) {
	s.opened = append(s.opened, req)
	a, b := net.Pipe()
	s.guest = b
	return a, &helperipc.Response{}, nil
}

// unixPair returns the two ends of a connected unix socket.
func unixPair(t *testing.T) (client, server *net.UnixConn) {
	t.Helper()
	l, err := net.Listen("unix", filepath.Join(t.TempDir(), "s"))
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
	return c.(*net.UnixConn), s.(*net.UnixConn)
}

func TestConsoleOwnerOnlyAndStreams(t *testing.T) {
	d, h := newLife(t)
	sh := &streamHelper{lifeHelper: h}
	d.Helper = sh
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStart, Policy: pol, Image: "imported"}))

	// Someone else is refused and nothing reaches the helper.
	cli, srv := unixPair(t)
	go d.console(srv, 1001, helperipc.Request{Op: helperipc.OpConsole, Name: "demo"})
	var resp helperipc.Response
	if err := proto.ReadMax(cli, TypeResponse, &resp, helperipc.MaxFrame); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(resp.Error, "only its owner or root") || len(sh.opened) != 0 {
		t.Fatalf("resp %+v opened %v", resp, sh.opened)
	}

	// The owner gets a stream, and only the console fields reach the helper.
	cli, srv = unixPair(t)
	resp = helperipc.Response{}
	done := make(chan struct{})
	go func() {
		d.console(srv, 1000, helperipc.Request{Op: helperipc.OpConsole, Name: "demo", Port: 22, Policy: "x"})
		close(done)
	}()
	if err := proto.ReadMax(cli, TypeResponse, &resp, helperipc.MaxFrame); err != nil || resp.Error != "" {
		t.Fatalf("resp %+v err %v", resp, err)
	}
	if len(sh.opened) != 1 || sh.opened[0].Op != helperipc.OpConsole || sh.opened[0].Name != "demo" || sh.opened[0].Port != 0 || sh.opened[0].Policy != "" {
		t.Fatalf("helper got %+v", sh.opened)
	}
	cli.SetDeadline(time.Now().Add(3 * time.Second))
	go sh.guest.Write([]byte("login: "))
	buf := make([]byte, 16)
	n, err := cli.Read(buf)
	if err != nil || string(buf[:n]) != "login: " {
		t.Fatalf("read %q %v", buf[:n], err)
	}
	got := make(chan string, 1)
	go func() { b := make([]byte, 16); n, _ := sh.guest.Read(b); got <- string(b[:n]) }()
	cli.Write([]byte("root\r"))
	if s := <-got; s != "root\r" {
		t.Errorf("guest got %q", s)
	}
	cli.Close() // the user leaves
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("the daemon kept the stream open after the client left")
	}
}

func TestConsoleNeedsAStreamingHelper(t *testing.T) {
	d, h := newLife(t) // lifeHelper cannot stream
	d.NoOwners = true
	_ = h
	cli, srv := unixPair(t)
	go d.console(srv, 0, helperipc.Request{Op: helperipc.OpConsole, Name: "demo"})
	var resp helperipc.Response
	if err := proto.ReadMax(cli, TypeResponse, &resp, helperipc.MaxFrame); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(resp.Error, "cannot open a console") {
		t.Errorf("resp %+v", resp)
	}
}
