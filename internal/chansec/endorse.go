package chansec

// Cross-host VM identity.
//
// A VM's end-to-end certificate is signed by its own host's peer CA, which no
// other host knows. To let VMs on two paired hosts verify each other without
// trusting either router, trust is carried by the helpers:
//
//   - The helper of the VM's host signs an Endorsement with the host's peer
//     key (the one paired hosts pin): "for that paired host, at this time: VM
//     NAME has end-to-end key K".
//   - The helper of the other host checks it against the paired host's key
//     and issues a cross-certificate, signed by its own peer CA, for the
//     name NAME.PEER over K. Its agents already trust that CA.
//
// A router or daemon only carries these blobs. It cannot forge an
// endorsement (no host key) or a cross-certificate (no CA key).

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"net"
	"strings"
	"time"

	"scuro/internal/channelkey"
	"scuro/internal/strictjson"
)

// endorseContext starts every endorsement message. A TLS 1.3 CertificateVerify
// input starts with 64 spaces, so the two can never be mistaken for each other.
const endorseContext = "scuro-vm-endorsement-v3\x00"

// EndorsementLife is how old an endorsement may be, and how far the clock of the
// other host may run ahead. A host signs a new one for each stream. An old one
// names the key of a boot that can have ended, and the key can have leaked since.
const EndorsementLife = time.Hour

// Endorsement is a host's signed statement about one of its VMs' keys.
type Endorsement struct {
	Name   string               // the VM's name on its host
	Key    channelkey.PublicKey // its end-to-end public key
	Issued int64                // when the host signed it, in Unix seconds
	Sig    []byte               // by the host's peer key, over EndorsementMessage
}

// validVMName allows what a workload name allows and nothing that could blur
// the NAME.PEER form of a cross-certificate.
func validVMName(s string) bool {
	if len(s) < 1 || len(s) > 63 || s[0] < 'a' || s[0] > 'z' || s[len(s)-1] == '-' {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}

// EndorsementMessage is the exact byte string a host signs: that its VM name has
// key, for the host with the peer key fingerprint to (hex SHA-256), at issued.
func EndorsementMessage(name string, key channelkey.PublicKey, to string, issued int64) ([]byte, error) {
	if sum, err := hex.DecodeString(to); !validVMName(name) || len(key) != channelkey.PublicKeySize || err != nil || len(sum) != sha256.Size {
		return nil, errors.New("chansec: bad endorsement")
	}
	return append(fmt.Appendf(nil, "%s%s\x00%s\x00%d\x00", endorseContext, name, to, issued), key...), nil
}

// Endorse signs a statement for the paired host with the fingerprint to that the
// VM name has the end-to-end key key now. It signs only messages of this shape,
// never anything else.
func (k *RouterKey) Endorse(name string, key channelkey.PublicKey, to string, now time.Time) (Endorsement, error) {
	if k == nil || k.key == nil {
		return Endorsement{}, errors.New("chansec: no peer key")
	}
	issued := now.Unix()
	msg, err := EndorsementMessage(name, key, to, issued)
	if err != nil {
		return Endorsement{}, err
	}
	s, err := newBufSigner(k.key)
	if err != nil {
		return Endorsement{}, err
	}
	sig, err := s.Sign(nil, msg, nil)
	if err != nil {
		return Endorsement{}, err
	}
	return Endorsement{Name: name, Key: append(channelkey.PublicKey(nil), key...), Issued: issued, Sig: sig}, nil
}

// VerifyEndorsement checks e against the host's peer public key. self is the
// fingerprint of the host that checks: a statement that was made for another
// host does not count here.
func VerifyEndorsement(host channelkey.PublicKey, e Endorsement, self string, now time.Time) error {
	msg, err := EndorsementMessage(e.Name, e.Key, self, e.Issued)
	if err != nil {
		return err
	}
	if len(host) != channelkey.PublicKeySize || !channelkey.Verify(host, msg, e.Sig) {
		return errors.New("chansec: the endorsement is not signed by that host for this one")
	}
	if from, to := endorsedFor(e.Issued); now.Before(from) || now.After(to) {
		return fmt.Errorf("chansec: the endorsement has the time %s, more than an hour from this host's clock. Compare the clocks of both hosts",
			time.Unix(e.Issued, 0).UTC().Format(time.RFC3339))
	}
	return nil
}

// endorsedFor is the time in which a statement of the time issued counts.
func endorsedFor(issued int64) (from, to time.Time) {
	t := time.Unix(issued, 0)
	return t.Add(-EndorsementLife), t.Add(EndorsementLife)
}

// CrossName is the name a cross-certificate carries: the VM's name on its
// host, then the nickname of that host here.
func CrossName(vm, peer string) string { return vm + "." + peer }

// IssueCross makes a certificate, signed by this host's peer CA, that says the
// key (already vouched for by the paired host called peer) belongs to the VM
// vm on that host. The caller must have verified the endorsement first. issued
// is the time of the endorsement: the certificate counts no longer than it, or
// a router could keep it and use it after the key has leaked.
func (ca *PeerCA) IssueCross(vm, peer string, key channelkey.PublicKey, issued int64) ([]byte, error) {
	if ca == nil || ca.key == nil {
		return nil, errors.New("chansec: no end-to-end CA key")
	}
	if !validVMName(vm) || !validVMName(peer) || len(key) != channelkey.PublicKeySize {
		return nil, errors.New("chansec: bad cross-certificate request")
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 63))
	if err != nil {
		return nil, err
	}
	from, to := endorsedFor(issued)
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		DNSNames:     []string{CrossName(vm, peer)},
		NotBefore:    from,
		NotAfter:     to,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	signer, err := newBufSigner(ca.key)
	if err != nil {
		return nil, err
	}
	parent := &x509.Certificate{SerialNumber: big.NewInt(1)}
	pub, err := key.Crypto()
	if err != nil {
		return nil, err
	}
	return x509.CreateCertificate(rand.Reader, tmpl, parent, pub, signer)
}

// CheckCross verifies that der is a cross-certificate made by the CA ca for
// exactly the name want ("vm.peer") that counts at now, and returns the key it
// vouches for.
func CheckCross(der []byte, ca channelkey.PublicKey, want string, now time.Time) (channelkey.PublicKey, error) {
	if strings.Count(want, ".") != 1 {
		return nil, fmt.Errorf("chansec: %q is not NAME.PEER", want)
	}
	c, err := checkPeerCert(der, ca, want)
	if err != nil {
		return nil, err
	}
	if now.Before(c.NotBefore) || now.After(c.NotAfter) {
		return nil, fmt.Errorf("chansec: the certificate for %s counts from %s to %s, and this VM's clock says %s",
			want, c.NotBefore.UTC().Format(time.RFC3339), c.NotAfter.UTC().Format(time.RFC3339), now.UTC().Format(time.RFC3339))
	}
	key, ok := channelkey.FromCrypto(c.PublicKey)
	if !ok {
		return nil, ErrWrongPeer
	}
	return key, nil
}

// PeerDiskPublic returns the public key of the identity on a peer disk
// image, without touching the private key.
func PeerDiskPublic(disk []byte) (channelkey.PublicKey, error) {
	if len(disk) < peerJSONOff || string(disk[:len(peerMagic)]) != peerMagic {
		return nil, errors.New("chansec: not a peer disk")
	}
	rest := disk[peerJSONOff:]
	for len(rest) > 0 && rest[len(rest)-1] == 0 {
		rest = rest[:len(rest)-1]
	}
	var b peerBundle
	if err := strictjson.Unmarshal(rest, &b); err != nil {
		return nil, err
	}
	c, err := x509.ParseCertificate(b.Cert)
	if err != nil {
		return nil, err
	}
	k, ok := channelkey.FromCrypto(c.PublicKey)
	if !ok {
		return nil, errors.New("chansec: peer disk key is not ML-DSA-65")
	}
	return k, nil
}

// crossConfig is the TLS configuration for a session with a VM on a paired
// host. That VM's certificate is signed by a CA this one does not know, so the
// name and CA checks of config do not apply; instead the session must be made
// with exactly the key that a cross-certificate (made by this host's CA)
// vouches for. TLS itself proves the other end holds that key.
func (p *Peer) crossConfig(key channelkey.PublicKey) *tls.Config {
	return RequireHybrid(&tls.Config{
		Certificates:       []tls.Certificate{p.cert},
		InsecureSkipVerify: true, // replaced by the key check below
		ClientAuth:         tls.RequireAnyClientCert,
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			if len(raw) != 1 {
				return errors.New("chansec: peer must present exactly one certificate")
			}
			c, err := x509.ParseCertificate(raw[0])
			if err != nil {
				return err
			}
			k, ok := channelkey.FromCrypto(c.PublicKey)
			if !ok || !k.Equal(key) {
				return ErrWrongPeer
			}
			return nil
		},
	})
}

// CrossKey checks that cross is a cross-certificate made by this VM's own CA
// for exactly want ("vm.peer") and returns the key it vouches for.
func (p *Peer) CrossKey(cross []byte, want string) (channelkey.PublicKey, error) {
	return CheckCross(cross, p.CA, want, time.Now())
}

// ClientCross starts an end-to-end session to the VM want ("vm.peer") on a
// paired host over c. cross is the certificate this host's helper issued for
// it. c is closed on failure.
func (p *Peer) ClientCross(c net.Conn, cross []byte, want string, timeout time.Duration) (*tls.Conn, error) {
	key, err := p.CrossKey(cross, want)
	if err != nil {
		c.Close()
		return nil, err
	}
	return handshake(tls.Client(c, p.crossConfig(key)), c, timeout)
}

// ServerCross accepts an end-to-end session from the VM want ("vm.peer") on a
// paired host over c, vouched for by cross. c is closed on failure.
func (p *Peer) ServerCross(c net.Conn, cross []byte, want string, timeout time.Duration) (*tls.Conn, error) {
	key, err := p.CrossKey(cross, want)
	if err != nil {
		c.Close()
		return nil, err
	}
	return handshake(tls.Server(c, p.crossConfig(key)), c, timeout)
}
