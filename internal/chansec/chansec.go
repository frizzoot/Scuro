// Package chansec authenticates and encrypts every vsock link between a guest
// agent and the host router with TLS 1.3 and pinned ML-DSA-65 keys.
//
// Why: vsock carries no notion of which host process is on the other end. Any
// local user on the host can open a vsock connection to a guest's CID, and any
// local user can listen on the router's port if the router is not running. So
// the guest must check that it is really talking to the Scuro router, and the
// router must check that a stream really comes from the agent of the VM it
// thinks it is (the hypervisor-assigned CID says which VM; the key says which
// process inside it).
//
// There is no certificate authority and no expiry. Each side has one key:
//
//   - The root helper makes the router's key and signs for the daemon (see
//     routerkey.go). The helper puts its public-key fingerprint on each
//     guest's kernel command line (scuro.trust=...), which only root on the
//     host can set.
//   - Each agent makes a fresh key at boot, before the workload starts, and
//     enrolls it with the router over a stream the router identifies by CID.
//     The router pins the first key a VM enrolls and refuses any other, so a
//     workload that later gains root in its guest cannot swap keys.
//
// Certificates are only a carrier for the key; peers are checked by comparing
// the presented public key with the pinned one. TLS 1.3's CertificateVerify
// proves the peer holds the matching private key.
package chansec

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"net"
	"time"

	"scuro/internal/channelkey"
)

// CmdlineKey is the kernel command line parameter that carries the router's
// public key to the guest.
const CmdlineKey = "scuro.trust"

// Identity is one side's key pair and the self-signed certificate that carries
// its public key in the TLS handshake.
type Identity struct {
	Public channelkey.PublicKey
	cert   tls.Certificate
}

// NewIdentity makes a fresh key. name only labels the certificate for logs and
// debugging; it is never used for authorization.
func NewIdentity(name string) (*Identity, error) {
	pub, priv, err := channelkey.GenerateKey()
	if err != nil {
		return nil, err
	}
	der, err := selfSignedCert(name, pub, priv)
	if err != nil {
		return nil, err
	}
	return &Identity{Public: pub, cert: tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}}, nil
}

// selfSignedCert makes the certificate that carries pub in a handshake. name
// only labels it; validity is never checked by either side.
func selfSignedCert(name string, pub channelkey.PublicKey, priv crypto.Signer) ([]byte, error) {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 63))
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		DNSNames:     []string{name},
		// The guest clock can be wrong at boot and validity is never checked;
		// a wide window just keeps generic tools from complaining.
		NotBefore: now.Add(-24 * time.Hour),
		NotAfter:  now.Add(10 * 365 * 24 * time.Hour),
		KeyUsage:  x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{
			x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth,
		},
	}
	key, err := pub.Crypto()
	if err != nil {
		return nil, err
	}
	return x509.CreateCertificate(rand.Reader, tmpl, tmpl, key, priv)
}

// EncodeKey is the text form of a public key: unpadded base64url used in peer bundles.
func EncodeKey(k channelkey.PublicKey) string { return base64.RawURLEncoding.EncodeToString(k) }

// DecodeKey parses EncodeKey's output and rejects anything that is not exactly
// one ML-DSA-65 public key.
func DecodeKey(s string) (channelkey.PublicKey, error) {
	b, err := base64.RawURLEncoding.Strict().DecodeString(s)
	if err != nil || len(b) != channelkey.PublicKeySize {
		return nil, errors.New("chansec: not an ML-DSA-65 public key")
	}
	return channelkey.PublicKey(b), nil
}

// TrustPin is the router public-key fingerprint passed to the guest.
type TrustPin []byte

func PinKey(key channelkey.PublicKey) TrustPin {
	h := sha256.New()
	h.Write([]byte("scuro-router-mldsa65-v1\x00"))
	h.Write(key)
	return h.Sum(nil)
}

func EncodePin(key channelkey.PublicKey) string {
	return "mldsa65." + base64.RawURLEncoding.EncodeToString(PinKey(key))
}

func DecodePin(text string) (TrustPin, error) {
	const prefix = "mldsa65."
	if len(text) != len(prefix)+43 || text[:len(prefix)] != prefix {
		return nil, errors.New("chansec: invalid ML-DSA router pin")
	}
	pin, err := base64.RawURLEncoding.Strict().DecodeString(text[len(prefix):])
	if err != nil || len(pin) != sha256.Size {
		return nil, errors.New("chansec: invalid ML-DSA router pin")
	}
	return pin, nil
}

func Pinned(want TrustPin) Pin {
	return func(key channelkey.PublicKey) error {
		if !bytes.Equal(want, PinKey(key)) {
			return ErrWrongKey
		}
		return nil
	}
}

// ErrWrongKey means the peer completed a handshake with a key other than the
// pinned one.
var ErrWrongKey = errors.New("chansec: peer key does not match the pinned key")

// Pin decides whether a peer's public key is acceptable. It returns nil to
// accept.
type Pin func(channelkey.PublicKey) error

// Exactly pins one key.
func Exactly(want channelkey.PublicKey) Pin {
	return func(got channelkey.PublicKey) error {
		if len(want) != channelkey.PublicKeySize || !want.Equal(got) {
			return ErrWrongKey
		}
		return nil
	}
}

// AnyKey accepts any key. Only enrollment uses it, and it pins the key the
// peer proved it holds once the handshake is done.
func AnyKey(channelkey.PublicKey) error { return nil }

func (id *Identity) config(pin Pin) *tls.Config {
	return RequireHybrid(&tls.Config{
		Certificates: []tls.Certificate{id.cert},
		// Chain and name checks are replaced by the key pin below; the
		// handshake signature is still verified against the presented key.
		InsecureSkipVerify: true,
		ClientAuth:         tls.RequireAnyClientCert,
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			if len(raw) != 1 {
				return errors.New("chansec: peer must present exactly one certificate")
			}
			c, err := x509.ParseCertificate(raw[0])
			if err != nil {
				return fmt.Errorf("chansec: %w", err)
			}
			k, ok := channelkey.FromCrypto(c.PublicKey)
			if !ok {
				return errors.New("chansec: peer key is not ML-DSA-65")
			}
			return pin(k)
		},
	})
}

// Client runs the client side of a handshake on c, presenting id and accepting
// only a server whose key passes pin. c is closed on failure.
func (id *Identity) Client(c net.Conn, pin Pin, timeout time.Duration) (*tls.Conn, error) {
	return handshake(tls.Client(c, id.config(pin)), c, timeout)
}

// Server runs the server side of a handshake on c, presenting id and requiring
// a client key that passes pin. c is closed on failure.
func (id *Identity) Server(c net.Conn, pin Pin, timeout time.Duration) (*tls.Conn, error) {
	return handshake(tls.Server(c, id.config(pin)), c, timeout)
}

func handshake(t *tls.Conn, raw net.Conn, timeout time.Duration) (*tls.Conn, error) {
	raw.SetDeadline(time.Now().Add(timeout))
	if err := t.Handshake(); err != nil {
		raw.Close()
		return nil, err
	}
	raw.SetDeadline(time.Time{})
	return t, nil
}

// PeerKey returns the public key a completed handshake authenticated.
func PeerKey(t *tls.Conn) channelkey.PublicKey {
	cs := t.ConnectionState()
	if len(cs.PeerCertificates) != 1 {
		return nil
	}
	k, _ := channelkey.FromCrypto(cs.PeerCertificates[0].PublicKey)
	return k
}

// LooksLikeTLS reports whether the first byte of a stream is a TLS handshake
// record. Scuro's own plaintext frames start with a zero length byte, so this
// tells a plaintext agent apart from a TLS one for a clearer error message.
func LooksLikeTLS(first byte) bool { return first == 0x16 }
