package chansec

import (
	"io"
	"strings"
	"testing"
	"time"

	"scuro/internal/channelkey"
)

func ids(t *testing.T, n int) []*Identity {
	t.Helper()
	out := make([]*Identity, n)
	for i := range out {
		id, err := NewIdentity("test.scuro")
		if err != nil {
			t.Fatal(err)
		}
		out[i] = id
	}
	return out
}

// pair runs a handshake between client and server over a pipe and returns
// each side's error.
func pair(client, server *Identity, clientPin, serverPin Pin) (cerr, serr error) {
	a, b := tcpPair()
	done := make(chan error, 1)
	go func() {
		tc, err := server.Server(b, serverPin, 2*time.Second)
		if err == nil {
			// Echo one message, so the client can check data flows.
			buf := make([]byte, 4)
			if _, err = io.ReadFull(tc, buf); err == nil {
				_, err = tc.Write(buf)
			}
			tc.Close()
		}
		done <- err
	}()
	tc, cerr := client.Client(a, clientPin, 2*time.Second)
	if cerr == nil {
		tc.Write([]byte("ping"))
		buf := make([]byte, 4)
		if _, err := io.ReadFull(tc, buf); err != nil || string(buf) != "ping" {
			cerr = io.ErrUnexpectedEOF
		}
		tc.Close()
	} else {
		a.Close()
	}
	return cerr, <-done
}

func TestPinnedHandshake(t *testing.T) {
	i := ids(t, 3)
	router, guest, stranger := i[0], i[1], i[2]

	if c, s := pair(guest, router, Exactly(router.Public), Exactly(guest.Public)); c != nil || s != nil {
		t.Fatalf("matching keys: client %v, server %v", c, s)
	}
	// A stranger posing as the router: the guest must refuse it.
	if c, _ := pair(guest, stranger, Exactly(router.Public), Exactly(guest.Public)); c == nil {
		t.Error("guest accepted a server with the wrong key")
	}
	// A stranger posing as the guest: the router must refuse it.
	if _, s := pair(stranger, router, Exactly(router.Public), Exactly(guest.Public)); s == nil {
		t.Error("router accepted a client with the wrong key")
	}
}

func TestServerRequiresClientCert(t *testing.T) {
	i := ids(t, 1)
	a, b := tcpPair()
	go func() {
		defer a.Close()
		// A plain TLS client with no certificate at all.
		c := tlsClientNoCert(a)
		c.Handshake()
		c.Close()
	}()
	if _, err := i[0].Server(b, func(channelkey.PublicKey) error { return nil }, 2*time.Second); err == nil {
		t.Fatal("server accepted a client without a certificate")
	}
}

func TestKeyText(t *testing.T) {
	i := ids(t, 1)
	s := EncodePin(i[0].Public)
	if len(s) != 51 || strings.ContainsAny(s, " =+/") {
		t.Fatalf("encoded key %q not cmdline-safe", s)
	}
	k, err := DecodePin(s)
	if err != nil || Pinned(k)(i[0].Public) != nil {
		t.Fatalf("round trip: %v", err)
	}
	for _, bad := range []string{"", "AAAA", s + "A", s[:42] + "=", s + " init=/bin/sh", strings.Repeat("A", 44)} {
		if _, err := DecodePin(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestLooksLikeTLS(t *testing.T) {
	if !LooksLikeTLS(0x16) || LooksLikeTLS(0x00) {
		t.Fatal("wrong")
	}
}
