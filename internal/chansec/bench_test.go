package chansec

import (
	"io"
	"testing"
	"time"
)

// BenchmarkThroughput measures one direction of a pinned TLS stream over
// loopback TCP, to compare with plain splicing: go test -bench . ./internal/chansec
func BenchmarkThroughput(b *testing.B) {
	srv, _ := NewIdentity("router.scuro")
	cli, _ := NewIdentity("agent.scuro")
	a, c := tcpPair()
	defer a.Close()
	defer c.Close()
	done := make(chan struct{})
	go func() {
		tc, err := srv.Server(c, Exactly(cli.Public), 5*time.Second)
		if err == nil {
			io.Copy(io.Discard, tc)
		}
		close(done)
	}()
	tc, err := cli.Client(a, Exactly(srv.Public), 5*time.Second)
	if err != nil {
		b.Fatal(err)
	}
	buf := make([]byte, 32<<10)
	b.SetBytes(int64(len(buf)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := tc.Write(buf); err != nil {
			b.Fatal(err)
		}
	}
	tc.CloseWrite()
	<-done
}

// BenchmarkEndToEnd measures one direction of an end-to-end session nested in
// a pinned link, as a VM-to-VM stream carries it from the sending agent (both
// layers encrypt) to the receiver: go test -bench . ./internal/chansec
func BenchmarkEndToEnd(b *testing.B) {
	srv, _ := NewIdentity("router.scuro")
	cli, _ := NewIdentity("agent.scuro")
	ca, _ := NewPeerCA()
	da, _ := ca.Issue("a")
	db, _ := ca.Issue("b")
	pa, _ := ParsePeerDisk(da.Bytes())
	pb, _ := ParsePeerDisk(db.Bytes())
	a, c := tcpPair()
	defer a.Close()
	defer c.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		outer, err := srv.Server(c, Exactly(cli.Public), 5*time.Second)
		if err != nil {
			return
		}
		inner, err := pb.Server(outer, "a", 5*time.Second)
		if err == nil {
			io.Copy(io.Discard, inner)
		}
	}()
	outer, err := cli.Client(a, Exactly(srv.Public), 5*time.Second)
	if err != nil {
		b.Fatal(err)
	}
	tc, err := pa.Client(outer, "b", 5*time.Second)
	if err != nil {
		b.Fatal(err)
	}
	buf := make([]byte, 32<<10)
	b.SetBytes(int64(len(buf)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := tc.Write(buf); err != nil {
			b.Fatal(err)
		}
	}
	tc.CloseWrite()
	outer.CloseWrite()
	<-done
}
