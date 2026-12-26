package chansec

import (
	"crypto/tls"
	"net"
	"testing"
	"time"
)

func TestRequiredHybridKeyExchange(t *testing.T) {
	t.Setenv("GODEBUG", "tlsmlkem=0")
	server, err := NewIdentity("server")
	if err != nil {
		t.Fatal(err)
	}
	client, err := NewIdentity("client")
	if err != nil {
		t.Fatal(err)
	}
	for _, group := range []tls.CurveID{HybridGroup, tls.X25519} {
		t.Run(group.String(), func(t *testing.T) {
			a, b := net.Pipe()
			defer a.Close()
			defer b.Close()
			done := make(chan error, 1)
			go func() {
				_, err := server.Server(b, Exactly(client.Public), time.Second)
				done <- err
			}()
			cfg := client.config(Exactly(server.Public))
			cfg.CurvePreferences = []tls.CurveID{group}
			tc, err := handshake(tls.Client(a, cfg), a, time.Second)
			serverErr := <-done
			if group == HybridGroup {
				if err != nil || serverErr != nil || tc.ConnectionState().CurveID != HybridGroup {
					t.Fatalf("hybrid handshake failed: client %v, server %v", err, serverErr)
				}
			} else if err == nil || serverErr == nil {
				t.Fatal("accepted a classical-only handshake")
			}
		})
	}
}
