package router

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	"scuro/internal/proto"
)

// The next stream can belong to another VM.
func TestSpliceBuffersAreEmpty(t *testing.T) {
	b := getSpliceBuffer()
	copy(b[100:], "secret")
	putSpliceBuffer(b)
	if *b != [64 << 10]byte{} {
		t.Fatal("a buffer went back with data in it")
	}
}

// BenchmarkSplice moves data one way through a splice, in pieces of a size.
func BenchmarkSplice(b *testing.B) {
	for name, size := range map[string]int{"1KiB": 1 << 10, "32KiB": 32 << 10, "256KiB": 256 << 10} {
		b.Run(name, func(b *testing.B) {
			guest, in := tcpPair(b)
			out, site := tcpPair(b)
			go splice(in, out, time.Minute, time.Minute)
			go func() {
				piece := make([]byte, size)
				for range b.N {
					if _, err := guest.Write(piece); err != nil {
						return
					}
				}
				guest.Close()
			}()
			b.SetBytes(int64(size))
			b.ReportAllocs()
			if n, err := io.Copy(io.Discard, site); err != nil || n != int64(size)*int64(b.N) {
				b.Fatal(n, err)
			}
		})
	}
}

// BenchmarkSpliceShort opens a connection, sends one request and one answer.
func BenchmarkSpliceShort(b *testing.B) {
	b.ReportAllocs()
	for range b.N {
		guest, in := net.Pipe()
		out, site := net.Pipe()
		done := make(chan struct{})
		go func() { splice(in, out, time.Minute, time.Minute); close(done) }()
		var got [4]byte
		go guest.Write([]byte("ping"))
		if _, err := io.ReadFull(site, got[:]); err != nil {
			b.Fatal(err)
		}
		guest.Close()
		<-done
		site.Close()
	}
}

// Data in one direction keeps the other open: a long download sends nothing
// back, and a command that prints for a long time reads nothing.
func TestOneWayStreamIsNotIdle(t *testing.T) {
	const idle = 400 * time.Millisecond
	for name, join := range map[string]func(caller, answerer net.Conn, idle time.Duration){
		"splice": func(a, b net.Conn, idle time.Duration) { splice(a, b, idle, idle) }, "exec": spliceExec} {
		for _, way := range []string{"to the caller", "from the caller"} {
			t.Run(name+" "+way, func(t *testing.T) {
				t.Parallel()
				caller, in := tcpPair(t)
				out, answerer := tcpPair(t)
				done := make(chan struct{})
				go func() { join(in, out, idle); close(done) }()
				from, to := answerer, caller
				if way == "from the caller" {
					from, to = caller, answerer
				}
				var b [1]byte
				for end := time.Now().Add(4 * idle); time.Now().Before(end); time.Sleep(idle / 8) {
					from.Write([]byte{'x'})
					to.SetReadDeadline(time.Now().Add(10 * idle))
					if _, err := to.Read(b[:]); err != nil {
						t.Fatalf("closed while data came in: %v", err)
					}
				}
				select { // without data, it ends
				case <-done:
				case <-time.After(10 * idle):
					t.Error("an idle stream stays open")
				}
			})
		}
	}
}

// A quiet SSH login stays open. But when its program ends, a server in the VM that
// does not answer cannot hold the stream for as long.
func TestHalfClosedStreamEndsSoon(t *testing.T) {
	caller, in := tcpPair(t)
	out, server := tcpPair(t)
	done := make(chan struct{})
	go func() { splice(in, out, time.Hour, 100*time.Millisecond); close(done) }()
	select {
	case <-done:
		t.Fatal("a quiet stream ended")
	case <-time.After(400 * time.Millisecond):
	}
	caller.(*net.TCPConn).CloseWrite()
	if n, err := server.Read(make([]byte, 1)); n != 0 || err != io.EOF {
		t.Fatalf("the server did not get the end: %d, %v", n, err)
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the stream stays open after the end of its program")
	}
}

// What the owner opens on this host can be quiet for longer than a stream that a VM
// opens: a build that prints nothing, or a shell that waits for a key.
func TestQuietStreamsFromTheHostStayOpen(t *testing.T) {
	const idle = 50 * time.Millisecond
	h, _ := oneBlocked(t)
	h.r.IdleTimeout = idle
	code, g, done := openFromHost(t, h, 22, true)
	if code != proto.CodeOK {
		t.Fatal(code)
	}
	h.vms["on"] = execVM(t, "on", true)
	h.r.DialVM = func(context.Context, uint32) (net.Conn, error) {
		a, b := net.Pipe()
		go func() {
			defer b.Close()
			var hdr proto.InboundHeader
			if proto.Read(b, proto.TypeInboundHeader, &hdr) == nil && proto.Write(b, proto.TypeExecReply, proto.ConnectReply{Code: proto.CodeOK}) == nil {
				io.Copy(b, b)
			}
		}()
		return a, nil
	}
	caller, c := net.Pipe()
	defer caller.Close()
	caller.SetDeadline(time.Now().Add(5 * time.Second))
	started := make(chan string, 1)
	go func() {
		defer c.Close()
		h.r.ServeHostExec(c, "on", "", proto.ExecRequest{Kind: proto.ExecRun, Argv: []string{"make"}}, func(code, _ string) error { started <- code; return nil })
	}()
	if code := <-started; code != proto.CodeOK {
		t.Fatal(code)
	}
	time.Sleep(6 * idle)
	if !answers(g) {
		t.Error("a quiet SSH login ended")
	}
	if !answers(caller) {
		t.Error("a quiet command ended")
	}
	g.Close()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Error("the stream stays open after its program is gone")
	}
}
