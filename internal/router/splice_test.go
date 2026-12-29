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
	if *b != [32 << 10]byte{} {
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
