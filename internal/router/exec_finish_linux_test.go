package router

import (
	"context"
	"fmt"
	"net"
	"os"
	"sync"
	"syscall"
	"testing"
	"time"

	"scuro/internal/chansec"
	"scuro/internal/proto"
)

// Preserve Unix half-close semantics, including the error on a late write
// after a peer has sent its last frame and closed its socket.
func finishPair(t *testing.T) (*net.UnixConn, *net.UnixConn) {
	t.Helper()
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	conn := func(fd int) *net.UnixConn {
		f := os.NewFile(uintptr(fd), "exec-test")
		c, err := net.FileConn(f)
		f.Close()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c.(*net.UnixConn)
	}
	return conn(fds[0]), conn(fds[1])
}

// Hold the first write after stdout briefly, as if the host reader was slow.
// Close still has its normal effect and releases a blocked writer at once.
type finishHost struct {
	*net.UnixConn
	once            sync.Once
	waiting, closed chan struct{}
}

func (h *finishHost) Write(p []byte) (int, error) {
	if len(p) > 0 && p[0] == proto.ExecExit {
		close(h.waiting)
		select {
		case <-h.closed:
		case <-time.After(200 * time.Millisecond):
		}
	}
	return h.UnixConn.Write(p)
}
func (h *finishHost) Close() error {
	err := h.UnixConn.Close()
	h.once.Do(func() { close(h.closed) })
	return err
}

// No guest process is launched. The peer returns stdout, then a nonzero
// status and closes without needing the caller's stdin.
func TestExecFinishBeforeStdinEOF(t *testing.T) {
	for _, secure := range []bool{false, true} {
		t.Run(fmt.Sprintf("tls=%t", secure), func(t *testing.T) {
			h := newHarness(t)
			v := execVM(t, "fast", true)
			h.vms["fast"] = v
			guestID := newID(t)
			h.r.ID = newID(t)
			if secure {
				v.Secure = true
				v.enroll(guestID.Public)
			}
			cli, rawHost := finishPair(t)
			host := &finishHost{UnixConn: rawHost, waiting: make(chan struct{}), closed: make(chan struct{})}
			out, rawGuest := finishPair(t)
			h.r.DialVM = func(context.Context, uint32) (net.Conn, error) { return out, nil }
			cli.SetDeadline(time.Now().Add(5 * time.Second))
			allowExit := make(chan struct{})
			sent := make(chan error, 1)
			go func() {
				var guest net.Conn = rawGuest
				if secure {
					c, err := guestID.Server(rawGuest, chansec.Exactly(h.r.ID.Public), 2*time.Second)
					if err != nil {
						sent <- err
						return
					}
					guest = c
				}
				var hdr proto.InboundHeader
				if err := proto.Read(guest, proto.TypeInboundHeader, &hdr); err != nil {
					sent <- err
					return
				}
				if err := proto.Write(guest, proto.TypeExecReply, proto.ConnectReply{Code: proto.CodeOK}); err != nil {
					sent <- err
					return
				}
				if err := proto.WriteExecFrame(guest, proto.ExecStdout, []byte("ok")); err != nil {
					sent <- err
					return
				}
				select {
				case <-allowExit:
				case <-time.After(5 * time.Second):
					return
				}
				if err := proto.WriteExecFrame(guest, proto.ExecExit, proto.ExecStatus(7)); err != nil {
					sent <- err
					return
				}
				sent <- guest.Close()
			}()
			done := make(chan struct{})
			go func() {
				defer close(done)
				defer host.Close()
				h.r.ServeHostExec(host, "fast", "", proto.ExecRequest{Argv: []string{"true"}}, func(code, msg string) error {
					if code != proto.CodeOK {
						t.Errorf("open: %s %s", code, msg)
					}
					return nil
				})
			}()
			ch, b, err := proto.ReadExecFrame(cli)
			if err != nil || ch != proto.ExecStdout || string(b) != "ok" {
				t.Fatalf("stdout: %q %v", b, err)
			}
			close(allowExit)
			select {
			case err := <-sent:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("guest did not finish")
			}
			select {
			case <-host.waiting:
			case <-time.After(5 * time.Second):
				t.Fatal("router did not start delivering exit")
			}
			if err := proto.WriteExecFrame(cli, proto.ExecStdinEOF, nil); err != nil {
				t.Fatal(err)
			}
			ch, b, err = proto.ReadExecFrame(cli)
			cli.Close()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("router did not return")
			}
			if err != nil {
				t.Fatalf("stdout delivered, exit lost: %v", err)
			}
			code, err := proto.ParseExecStatus(b)
			if err != nil || ch != proto.ExecExit || code != 7 {
				t.Fatalf("status: %d, %v", code, err)
			}
		})
	}
}

// serveFinish opens an exec session whose guest is played by guest.
func serveFinish(t *testing.T, guest func(net.Conn)) (cli *net.UnixConn, done chan struct{}) {
	t.Helper()
	h := newHarness(t)
	h.vms["fast"] = execVM(t, "fast", true)
	cli, host := finishPair(t)
	out, rawGuest := finishPair(t)
	h.r.DialVM = func(context.Context, uint32) (net.Conn, error) { return out, nil }
	go func() {
		var hdr proto.InboundHeader
		if proto.Read(rawGuest, proto.TypeInboundHeader, &hdr) != nil {
			return
		}
		proto.Write(rawGuest, proto.TypeExecReply, proto.ConnectReply{Code: proto.CodeOK})
		guest(rawGuest)
	}()
	done = make(chan struct{})
	go func() {
		defer close(done)
		defer host.Close()
		h.r.ServeHostExec(host, "fast", "", proto.ExecRequest{Argv: []string{"true"}}, func(string, string) error { return nil })
	}()
	cli.SetDeadline(time.Now().Add(5 * time.Second))
	return cli, done
}

// A finished command releases its session even while the caller still
// holds its end open and sends nothing.
func TestExecFinishReleasesSessionWithoutCaller(t *testing.T) {
	cli, done := serveFinish(t, func(g net.Conn) {
		proto.WriteExecFrame(g, proto.ExecStderr, []byte("warn"))
		proto.WriteExecFrame(g, proto.ExecExit, proto.ExecStatus(3))
		g.Close()
	})
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("session stayed open after the guest finished")
	}
	ch, b, err := proto.ReadExecFrame(cli)
	if err != nil || ch != proto.ExecStderr || string(b) != "warn" {
		t.Fatalf("stderr: %d %q %v", ch, b, err)
	}
	ch, b, err = proto.ReadExecFrame(cli)
	if code, perr := proto.ParseExecStatus(b); err != nil || perr != nil || ch != proto.ExecExit || code != 3 {
		t.Fatalf("status: %d %q %v", ch, b, err)
	}
}

// A caller that goes away still ends a running command's session at once.
func TestExecCallerCloseEndsSession(t *testing.T) {
	cli, done := serveFinish(t, func(g net.Conn) {
		buf := make([]byte, 64)
		for {
			if _, err := g.Read(buf); err != nil {
				return
			}
		}
	})
	proto.WriteExecFrame(cli, proto.ExecStdin, []byte("data"))
	cli.Close()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("session stayed open after the caller left")
	}
}

// A guest that ends with no exit status leaves the caller with no status.
func TestExecMalformedEndIsNotSuccess(t *testing.T) {
	cli, done := serveFinish(t, func(g net.Conn) {
		proto.WriteExecFrame(g, proto.ExecStdout, []byte("partial"))
		g.Close()
	})
	ch, b, err := proto.ReadExecFrame(cli)
	if err != nil || ch != proto.ExecStdout || string(b) != "partial" {
		t.Fatalf("stdout: %d %q %v", ch, b, err)
	}
	if ch, _, err := proto.ReadExecFrame(cli); err == nil {
		t.Fatalf("a closed guest produced frame %d instead of an end with no status", ch)
	}
	<-done
}
