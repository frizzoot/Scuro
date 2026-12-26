// Package peer lets two Scuro hosts trust each other and talk over the LAN.
//
// A host has one long-lived ML-DSA-65 identity. Two hosts become peers only
// after an operator pairs them (see pair.go); after that each end pins the
// other's key and every connection is mutual TLS 1.3 with no other way in.
// VM routing policy is enforced separately by the router on both hosts.
package peer

import (
	"crypto"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
	"strings"
	"time"

	"scuro/internal/channelkey"
)

// Identity is this host's peer key and its self-signed certificate. The
// certificate only carries the public key; peers check the key, not a chain.
type Identity struct {
	Public channelkey.PublicKey
	Cert   tls.Certificate
}

// NewEphemeral makes a throwaway identity, used only for the TLS session of a
// pairing. It proves nothing about a host: the host's real identity is the
// long-lived key in the helper, which pairing binds by the code instead.
func NewEphemeral() (*Identity, error) {
	_, priv, err := channelkey.GenerateKey()
	if err != nil {
		return nil, err
	}
	return fromSigner(priv)
}

func fromSigner(priv *mldsa.PrivateKey) (*Identity, error) {
	der, err := selfSigned(priv.PublicKey(), priv)
	if err != nil {
		return nil, err
	}
	return &Identity{
		Public: priv.PublicKey().Bytes(),
		Cert:   tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv},
	}, nil
}

func selfSigned(pub *mldsa.PublicKey, signer crypto.Signer) ([]byte, error) {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 63))
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "scuro-peer"},
		// Validity is never checked; the pinned key is what counts.
		NotBefore:   now.Add(-24 * time.Hour),
		NotAfter:    now.Add(10 * 365 * 24 * time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	return x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, signer)
}

type remoteSigner struct {
	pub  channelkey.PublicKey
	sign func(msg []byte) ([]byte, error)
}

func (r *remoteSigner) Public() crypto.PublicKey {
	key, _ := r.pub.Crypto()
	return key
}

func (r *remoteSigner) Sign(_ io.Reader, msg []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts != nil && opts.HashFunc() != 0 {
		return nil, errors.New("peer: ML-DSA signs the whole message")
	}
	sig, err := r.sign(msg)
	if err != nil {
		return nil, err
	}
	if len(sig) != channelkey.SignatureSize || !channelkey.Verify(r.pub, msg, sig) {
		return nil, errors.New("peer: the signer returned a bad signature")
	}
	return sig, nil
}

// NewRemoteIdentity is this host's identity when the private key stays in the
// helper: pub and cert come from the helper, and each handshake is signed by
// asking it. If the helper goes away, handshakes fail and nothing is let in.
func NewRemoteIdentity(pub channelkey.PublicKey, cert []byte, sign func(msg []byte) ([]byte, error)) (*Identity, error) {
	if len(pub) != channelkey.PublicKeySize || len(cert) == 0 || sign == nil {
		return nil, errors.New("peer: bad remote identity")
	}
	c, err := x509.ParseCertificate(cert)
	if err != nil {
		return nil, err
	}
	if k, ok := channelkey.FromCrypto(c.PublicKey); !ok || !k.Equal(pub) {
		return nil, errors.New("peer: the certificate does not carry the identity key")
	}
	return &Identity{
		Public: pub,
		Cert:   tls.Certificate{Certificate: [][]byte{cert}, PrivateKey: &remoteSigner{pub: pub, sign: sign}},
	}, nil
}

// Fingerprint is the lowercase hex SHA-256 of a public key.
func Fingerprint(pub channelkey.PublicKey) string {
	s := sha256.Sum256(pub)
	return hex.EncodeToString(s[:])
}

// Fingerprint is this host's fingerprint.
func (id *Identity) Fingerprint() string { return Fingerprint(id.Public) }

// Short formats a fingerprint for people: its first 24 hex digits in groups
// of four. The full value is what is pinned and stored.
func Short(fp string) string {
	if len(fp) > 24 {
		fp = fp[:24]
	}
	var g []string
	for len(fp) > 4 {
		g = append(g, fp[:4])
		fp = fp[4:]
	}
	return strings.Join(append(g, fp), " ")
}

// ValidFingerprint reports whether s is a full fingerprint.
func ValidFingerprint(s string) bool {
	if len(s) != 64 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil && s == strings.ToLower(s)
}

// leafKey returns the ML-DSA-65 public key of the first certificate in a
// handshake, or an error for anything else.
func leafKey(raw [][]byte) (channelkey.PublicKey, error) {
	if len(raw) == 0 {
		return nil, errors.New("no certificate")
	}
	c, err := x509.ParseCertificate(raw[0])
	if err != nil {
		return nil, err
	}
	pub, ok := channelkey.FromCrypto(c.PublicKey)
	if !ok {
		return nil, fmt.Errorf("certificate key is %T, not ML-DSA-65", c.PublicKey)
	}
	return pub, nil
}

func randRead(b []byte) (int, error) { return rand.Read(b) }
