package chansec

import (
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"scuro/internal/channelkey"
)

func TestEndorsementRoundTrip(t *testing.T) {
	host, err := NewRouterKey("peer.scuro")
	if err != nil {
		t.Fatal(err)
	}
	vmPub, _, err := channelkey.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	self, now := strings.Repeat("a1", 32), time.Now()
	e, err := host.Endorse("web", vmPub, self, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyEndorsement(host.Public, e, self, now); err != nil {
		t.Fatal(err)
	}
	// Another host's key, a changed name or a changed key all fail.
	other, _ := NewRouterKey("peer.scuro")
	if VerifyEndorsement(other.Public, e, self, now) == nil {
		t.Error("verified under another host's key")
	}
	bad := e
	bad.Name = "db"
	if VerifyEndorsement(host.Public, bad, self, now) == nil {
		t.Error("verified under another name")
	}
	k2, _, _ := channelkey.GenerateKey()
	bad = e
	bad.Key = k2
	if VerifyEndorsement(host.Public, bad, self, now) == nil {
		t.Error("verified under another key")
	}
	bad = e
	bad.Issued++
	if VerifyEndorsement(host.Public, bad, self, now) == nil {
		t.Error("verified with another time")
	}
	if VerifyEndorsement(host.Public, e, strings.Repeat("b2", 32), now) == nil {
		t.Error("verified by a host that it was not made for")
	}
	for _, off := range []time.Duration{-EndorsementLife - time.Minute, EndorsementLife + time.Minute} {
		if err := VerifyEndorsement(host.Public, e, self, now.Add(off)); err == nil || !strings.Contains(err.Error(), "clocks") {
			t.Errorf("%s later: %v", off, err)
		}
	}
	for _, to := range []string{"", "a1", strings.Repeat("zz", 32)} {
		if _, err := host.Endorse("web", vmPub, to, now); err == nil {
			t.Errorf("endorsed for the host %q", to)
		}
	}
	for _, n := range []string{"", "a.b", "Web", "-x", "x-"} {
		if _, err := host.Endorse(n, vmPub, self, now); err == nil {
			t.Errorf("endorsed the name %q", n)
		}
	}
	if _, err := host.Endorse("web", vmPub[:5], self, now); err == nil {
		t.Error("endorsed a short key")
	}
}

func TestEndorsementIsNotATLSSignature(t *testing.T) {
	msg, err := EndorsementMessage("web", make([]byte, channelkey.PublicKeySize), strings.Repeat("a1", 32), 1)
	if err != nil || CheckSignInput(msg) == nil {
		t.Fatal("an endorsement message passes as a TLS CertificateVerify input")
	}
}

func TestCrossCertificate(t *testing.T) {
	ca, err := NewPeerCA()
	if err != nil {
		t.Fatal(err)
	}
	vmPub, _, _ := channelkey.GenerateKey()
	der, err := ca.IssueCross("web", "lab", vmPub, time.Now().Unix())
	if err != nil {
		t.Fatal(err)
	}
	k, err := CheckCross(der, ca.Public, "web.lab", time.Now())
	if err != nil || !k.Equal(vmPub) {
		t.Fatalf("cross check: %v", err)
	}
	if _, err := CheckCross(der, ca.Public, "web.other", time.Now()); err == nil {
		t.Error("accepted under another peer name")
	}
	if _, err := CheckCross(der, ca.Public, "db.lab", time.Now()); err == nil {
		t.Error("accepted under another VM name")
	}
	otherCA, _ := NewPeerCA()
	if _, err := CheckCross(der, otherCA.Public, "web.lab", time.Now()); err == nil {
		t.Error("accepted under another CA")
	}
	// A local certificate (name without a peer) is not a cross-certificate.
	if _, err := CheckCross(der, ca.Public, "web", time.Now()); err == nil {
		t.Error("accepted a name without a peer")
	}
	if _, err := ca.IssueCross("we.b", "lab", vmPub, time.Now().Unix()); err == nil {
		t.Error("issued for a dotted VM name")
	}
	// The certificate ends with the endorsement that it was made from.
	for _, off := range []time.Duration{-EndorsementLife - time.Minute, EndorsementLife + time.Minute} {
		if _, err := CheckCross(der, ca.Public, "web.lab", time.Now().Add(off)); err == nil {
			t.Errorf("the certificate still counts after %v", off)
		}
	}
}

func TestPeerDiskPublic(t *testing.T) {
	ca, _ := NewPeerCA()
	disk, err := ca.Issue("web")
	if err != nil {
		t.Fatal(err)
	}
	defer disk.Destroy()
	pub, err := PeerDiskPublic(disk.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	p, err := ParsePeerDisk(disk.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if key, ok := channelkey.FromCrypto(p.cert.Leaf.PublicKey); !ok || !key.Equal(pub) {
		t.Fatal("public key differs from the one the agent loads")
	}
}

func diskKey(t *testing.T, ca *PeerCA, name string) (*Peer, channelkey.PublicKey) {
	t.Helper()
	disk, err := ca.Issue(name)
	if err != nil {
		t.Fatal(err)
	}
	defer disk.Destroy()
	pub, err := PeerDiskPublic(disk.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	p, err := ParsePeerDisk(disk.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	return p, pub
}

func TestSessionAcrossHostsWithCrossCertificates(t *testing.T) {
	caA, _ := NewPeerCA()
	caB, _ := NewPeerCA()
	x, xKey := diskKey(t, caA, "x") // VM x on host A, which host B calls "a"
	y, yKey := diskKey(t, caB, "y") // VM y on host B, which host A calls "b"
	// Each host's helper issues a cross-certificate under its own CA, after
	// checking the other host's endorsement (tested in the helper).
	crossY, err := caA.IssueCross("y", "b", yKey, time.Now().Unix()) // x's agent gets this
	if err != nil {
		t.Fatal(err)
	}
	crossX, err := caB.IssueCross("x", "a", xKey, time.Now().Unix()) // y's agent gets this
	if err != nil {
		t.Fatal(err)
	}
	cc, sc := net.Pipe()
	type res struct {
		c   net.Conn
		err error
	}
	srv := make(chan res, 1)
	go func() {
		c, err := y.ServerCross(sc, crossX, "x.a", 5*time.Second)
		srv <- res{c, err}
	}()
	cli, err := x.ClientCross(cc, crossY, "y.b", 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	s := <-srv
	if s.err != nil {
		t.Fatal(s.err)
	}
	go cli.Write([]byte("hi"))
	buf := make([]byte, 2)
	if _, err := io.ReadFull(s.c, buf); err != nil || string(buf) != "hi" {
		t.Fatalf("read %q, %v", buf, err)
	}
	cli.Close()
	s.c.Close()
}

func TestCrossSessionRefusesOtherKeysAndNames(t *testing.T) {
	caA, _ := NewPeerCA()
	caB, _ := NewPeerCA()
	x, xKey := diskKey(t, caA, "x")
	_, yKey := diskKey(t, caB, "y")
	z, _ := diskKey(t, caB, "z") // another VM on host B
	crossX, _ := caB.IssueCross("x", "a", xKey, time.Now().Unix())
	crossY, _ := caA.IssueCross("y", "b", yKey, time.Now().Unix())

	// z answers where y was expected: it holds a valid certificate of its own
	// host, but not the key host A's helper vouched for.
	cc, sc := net.Pipe()
	go z.ServerCross(sc, crossX, "x.a", 2*time.Second)
	if c, err := x.ClientCross(cc, crossY, "y.b", 2*time.Second); err == nil {
		c.Close()
		t.Fatal("a different VM on the other host passed for y")
	}

	// A cross-certificate for another name, or one a router could mint with
	// a key of its own, is not accepted.
	if _, err := x.CrossKey(crossY, "z.b"); err == nil {
		t.Error("accepted a certificate for another name")
	}
	other, _ := NewPeerCA()
	forged, _ := other.IssueCross("y", "b", yKey, time.Now().Unix())
	if _, err := x.CrossKey(forged, "y.b"); err == nil {
		t.Error("accepted a certificate from a CA that is not this host's")
	}
	// Certificates of the two hosts' own CAs are not cross-certificates.
	if _, err := x.CrossKey([]byte("junk"), "y.b"); err == nil {
		t.Error("accepted junk")
	}
}
