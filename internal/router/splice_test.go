package router

import (
	"io"
	"net"
	"testing"
	"time"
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
			go splice(in, out, time.Minute)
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
		go func() { splice(in, out, time.Minute); close(done) }()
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
	for name, join := range map[string]func(caller, answerer net.Conn, idle time.Duration){"splice": splice, "exec": spliceExec} {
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
