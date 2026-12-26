package chansec

import (
	"bytes"
	"errors"
	"testing"
)

// verifyInput builds the exact input TLS 1.3 signs.
func verifyInput(ctx string, hashLen int) []byte {
	var b bytes.Buffer
	b.Write(bytes.Repeat([]byte{0x20}, 64))
	b.WriteString(ctx)
	b.WriteByte(0)
	b.Write(bytes.Repeat([]byte{0xAB}, hashLen))
	return b.Bytes()
}

func TestCheckSignInput(t *testing.T) {
	good := [][]byte{
		verifyInput(serverVerifyContext, 32),
		verifyInput(serverVerifyContext, 48),
		verifyInput(clientVerifyContext, 32),
	}
	for i, m := range good {
		if err := CheckSignInput(m); err != nil {
			t.Errorf("good %d refused: %v", i, err)
		}
	}
	bad := map[string][]byte{
		"empty":         nil,
		"plain data":    []byte("sign this please"),
		"short hash":    verifyInput(serverVerifyContext, 31),
		"long hash":     verifyInput(serverVerifyContext, 33),
		"no hash":       verifyInput(serverVerifyContext, 0),
		"other context": verifyInput("TLS 1.3, other CertificateVerify", 32),
		"no spaces":     append([]byte("x"), verifyInput(serverVerifyContext, 32)[1:]...),
		"trailing":      append(verifyInput(serverVerifyContext, 32), 0),
		"no zero byte":  bytes.Replace(verifyInput(serverVerifyContext, 32), []byte{0}, []byte{1}, 1),
		"x509 tbs":      append([]byte{0x30, 0x82, 0x01, 0x00}, make([]byte, 256)...),
	}
	for name, m := range bad {
		if CheckSignInput(m) == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestRouterKeySignsOnlyTLS(t *testing.T) {
	k, err := NewRouterKey("router.scuro")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := k.Sign([]byte("anything else")); err == nil {
		t.Fatal("signed arbitrary data")
	}
	if _, err := k.Sign(verifyInput(serverVerifyContext, 32)); err != nil {
		t.Fatal(err)
	}
	var nilKey *RouterKey
	if _, err := nilKey.Sign(verifyInput(serverVerifyContext, 32)); err == nil {
		t.Fatal("a missing key signed")
	}
}

// remote returns an Identity whose key is in a RouterKey, as in the daemon
// (identity) and helper (key).
func remote(t *testing.T) (*Identity, *RouterKey) {
	t.Helper()
	k, err := NewRouterKey("router.scuro")
	if err != nil {
		t.Fatal(err)
	}
	id, err := NewRemoteIdentity(k.Public, k.Cert, k.Sign)
	if err != nil {
		t.Fatal(err)
	}
	return id, k
}

// The remote identity completes the same pinned handshakes as a local one, in
// both roles (the router answers guests and also dials guests).
func TestRemoteIdentityHandshakes(t *testing.T) {
	router, k := remote(t)
	agent := ids(t, 1)[0]
	if cerr, serr := pair(agent, router, Exactly(k.Public), Exactly(agent.Public)); cerr != nil || serr != nil {
		t.Fatalf("router as server: client %v, server %v", cerr, serr)
	}
	if cerr, serr := pair(router, agent, Exactly(agent.Public), Exactly(k.Public)); cerr != nil || serr != nil {
		t.Fatalf("router as client: client %v, server %v", cerr, serr)
	}
}

func TestRemoteIdentityFailsClosed(t *testing.T) {
	k, err := NewRouterKey("router.scuro")
	if err != nil {
		t.Fatal(err)
	}
	agent := ids(t, 1)[0]
	cases := map[string]func(msg []byte) ([]byte, error){
		"helper gone":    func([]byte) ([]byte, error) { return nil, errors.New("no helper") },
		"empty reply":    func([]byte) ([]byte, error) { return nil, nil },
		"wrong key sign": func(m []byte) ([]byte, error) { o, _ := NewRouterKey("x"); return o.Sign(m) },
	}
	for name, sign := range cases {
		id, err := NewRemoteIdentity(k.Public, k.Cert, sign)
		if err != nil {
			t.Fatal(err)
		}
		cerr, serr := pair(agent, id, Exactly(k.Public), AnyKey)
		if cerr == nil && serr == nil {
			t.Errorf("%s: handshake succeeded", name)
		}
	}
}

func TestNewRemoteIdentityRejects(t *testing.T) {
	k, _ := NewRouterKey("router.scuro")
	other, _ := NewRouterKey("other")
	sign := func([]byte) ([]byte, error) { return nil, nil }
	if _, err := NewRemoteIdentity(k.Public[:5], k.Cert, sign); err == nil {
		t.Error("short key accepted")
	}
	if _, err := NewRemoteIdentity(k.Public, nil, sign); err == nil {
		t.Error("no certificate accepted")
	}
	if _, err := NewRemoteIdentity(k.Public, other.Cert, sign); err == nil {
		t.Error("a certificate for a different key accepted")
	}
	if _, err := NewRemoteIdentity(k.Public, k.Cert, nil); err == nil {
		t.Error("no signer accepted")
	}
}
