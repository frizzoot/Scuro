package chansec

import (
	"bytes"
	"crypto"
	"io"
	"net"
	"testing"
	"time"

	"scuro/internal/channelkey"
)

func mustPeer(t *testing.T, ca *PeerCA, name string) *Peer {
	t.Helper()
	buf, err := ca.Issue(name)
	if err != nil {
		t.Fatal(err)
	}
	defer buf.Destroy()
	disk := buf.Bytes()
	if len(disk) != PeerDiskSize {
		t.Fatalf("disk is %d bytes", len(disk))
	}
	p, err := ParsePeerDisk(disk)
	if err != nil {
		t.Fatal(err)
	}
	if p.Name != name || !p.CA.Equal(ca.Public) {
		t.Fatalf("parsed %q", p.Name)
	}
	return p
}

// e2e runs a client from a to want over a pipe and a server in b expecting
// from, and reports both errors.
func e2e(a *Peer, want string, b *Peer, from string) (cerr, serr error) {
	c1, c2 := net.Pipe()
	done := make(chan error, 1)
	go func() {
		tc, err := b.Server(c2, from, time.Second)
		if err == nil {
			_, err = io.Copy(tc, tc) // echo
			tc.Close()
		}
		done <- err
	}()
	tc, err := a.Client(c1, want, time.Second)
	if err == nil {
		tc.Write([]byte("ping"))
		buf := make([]byte, 4)
		if _, err = io.ReadFull(tc, buf); err == nil && !bytes.Equal(buf, []byte("ping")) {
			err = io.ErrUnexpectedEOF
		}
		tc.Close()
	}
	c1.Close()
	select {
	case serr = <-done:
	case <-time.After(2 * time.Second):
	}
	return err, serr
}

func TestPeerRoundTrip(t *testing.T) {
	ca, _ := NewPeerCA()
	a, b := mustPeer(t, ca, "pi-box"), mustPeer(t, ca, "gpu-llm-server")
	if cerr, _ := e2e(a, "gpu-llm-server", b, "pi-box"); cerr != nil {
		t.Fatalf("client: %v", cerr)
	}
}

func TestPeerWrongName(t *testing.T) {
	ca, _ := NewPeerCA()
	a, b := mustPeer(t, ca, "pi-box"), mustPeer(t, ca, "other")
	// The router connected pi-box to "other" while it asked for gpu-llm-server.
	if cerr, _ := e2e(a, "gpu-llm-server", b, "pi-box"); cerr == nil {
		t.Fatal("client accepted the wrong VM")
	}
	// The router claims the stream is from x while it is from pi-box.
	if _, serr := e2e(a, "other", b, "x"); serr == nil {
		t.Fatal("server accepted the wrong source")
	}
}

func TestPeerOtherCA(t *testing.T) {
	ca, _ := NewPeerCA()
	evil, _ := NewPeerCA() // e.g. a compromised router minting its own
	a, fake := mustPeer(t, ca, "pi-box"), mustPeer(t, evil, "gpu-llm-server")
	if cerr, _ := e2e(a, "gpu-llm-server", fake, "pi-box"); cerr == nil {
		t.Fatal("client accepted a certificate from another CA")
	}
}

func TestParsePeerDiskRejects(t *testing.T) {
	ca, _ := NewPeerCA()
	buf, _ := ca.Issue("vm")
	disk := append([]byte(nil), buf.Bytes()...)
	buf.Destroy()
	bad := map[string][]byte{
		"empty":      make([]byte, PeerDiskSize),
		"no magic":   append([]byte("X"), disk[1:]...),
		"truncated":  disk[:60],
		"extra json": append(append([]byte{}, disk[:peerJSONOff+bytes.IndexByte(disk[peerJSONOff:], 0)]...), []byte(`{}`)...),
		"wrong seed": func() []byte { d := append([]byte(nil), disk...); d[peerSeedOff] ^= 1; return d }(),
	}
	other, _ := NewPeerCA()
	// Splice another CA's key into an otherwise good bundle.
	mixed := bytes.Replace(disk, []byte(EncodeKey(ca.Public)), []byte(EncodeKey(other.Public)), 1)
	bad["wrong ca"] = mixed
	for name, d := range bad {
		if _, err := ParsePeerDisk(d); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := ca.Issue(""); err == nil {
		t.Error("issued for an empty name")
	}
}

func TestPeerKeysLiveInProtectedMemory(t *testing.T) {
	ca, _ := NewPeerCA()
	if ca.key.Len() != channelkey.SeedSize {
		t.Fatal("CA key not in a secret buffer")
	}
	p := mustPeer(t, ca, "vm")
	// The TLS signer reads the protected buffer; it holds no key bytes of its own.
	priv := p.cert.PrivateKey.(*bufSigner)
	if priv.key != p.key {
		t.Error("peer private key is not the protected buffer")
	}
	// The disk's JSON (which passes through encoding/json) never holds the seed.
	buf, _ := ca.Issue("vm")
	defer buf.Destroy()
	d := buf.Bytes()
	if bytes.Contains(d[peerJSONOff:], d[peerSeedOff:peerJSONOff]) {
		t.Error("seed found in the JSON part")
	}
}

// Signing must work with a seed in protected memory outside the Go heap.
func TestBufSigner(t *testing.T) {
	key, err := newKey()
	if err != nil {
		t.Fatal(err)
	}
	defer key.Destroy()
	s, err := newBufSigner(key)
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("hello")
	sig, err := s.Sign(nil, msg, nil)
	if err != nil || !channelkey.Verify(s.pub, msg, sig) {
		t.Fatalf("bad signature: %v", err)
	}
	if _, err := s.Sign(nil, msg, crypto.SHA256); err == nil {
		t.Error("signed with a hash option")
	}
	key.Destroy()
	if _, err := s.Sign(nil, msg, nil); err == nil {
		t.Error("signed with a destroyed key")
	}
	if _, err := newBufSigner(nil); err == nil {
		t.Error("nil key accepted")
	}
}
