package chansec

// End-to-end (router-blind) encryption between VMs.
//
// The links above end at the router, so on its own the router sees VM-to-VM
// traffic in plain text while it splices the two links together. For a
// VM-to-VM stream the two agents also run a TLS 1.3 session with each other
// inside the spliced stream. The router still decides whether the route is
// allowed, and can still cut the stream, but it only ever carries ciphertext.
//
// Peer identities come from the privileged helper, not the router. When the
// helper starts a VM it makes a fresh ML-DSA-65 key and a certificate naming the
// VM, signs the certificate with a key that exists only in the helper's
// memory (the peer CA), and hands the key, the certificate and the CA's public
// key to the guest on a small read-only disk. The router never sees any of
// them, so a compromised router can neither read a VM-to-VM session nor pose
// as one VM to another: it has no key the peer CA signed.
//
// What it does not hide: which VMs talk, on which port, when, and how much.
// And root on the host can still read guest memory; only confidential
// computing hardware (SEV-SNP, TDX) closes that.

import (
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net"
	"time"

	"scuro/internal/channelkey"
	"scuro/internal/secret"
	"scuro/internal/strictjson"
)

// PeerCA signs VM peer certificates. It lives only in the helper's memory and
// is made fresh each time the helper starts; every VM stops with the helper,
// so no certificate outlives the CA that signed it. The private key sits in a
// secret.Buffer for the helper's lifetime: locked in RAM (never swapped) and
// left out of core dumps.
type PeerCA struct {
	Public channelkey.PublicKey
	key    *secret.Buffer // ML-DSA-65 seed
}

// NewPeerCA makes a fresh CA key.
func NewPeerCA() (*PeerCA, error) {
	key, err := newKey()
	if err != nil {
		return nil, err
	}
	signer, err := newBufSigner(key)
	if err != nil {
		key.Destroy()
		return nil, err
	}
	return &PeerCA{Public: signer.pub, key: key}, nil
}

// newKey makes an ML-DSA-65 seed directly in protected memory.
func newKey() (*secret.Buffer, error) {
	key, err := secret.New(channelkey.SeedSize)
	if err != nil {
		return nil, err
	}
	if _, err := rand.Read(key.Bytes()); err != nil {
		key.Destroy()
		return nil, err
	}
	return key, nil
}

func keyFromSeed(seed []byte) (*secret.Buffer, error) {
	if len(seed) != channelkey.SeedSize {
		return nil, errors.New("chansec: invalid seed size")
	}
	key, err := secret.New(channelkey.SeedSize)
	if err == nil {
		copy(key.Bytes(), seed)
	}
	return key, err
}

// PeerDiskSize is the size of the disk that carries a VM's peer bundle.
const PeerDiskSize = 16 << 10

// A peer disk is peerMagic, then the VM's 32-byte ML-DSA seed, then a JSON
// peerBundle with the public parts, then zeros. The seed is raw bytes at a
// fixed place so it never passes through the JSON encoder's buffers.
const (
	peerMagic   = "SCURO-PEER-3\n"
	peerSeedOff = len(peerMagic)
	peerJSONOff = peerSeedOff + channelkey.SeedSize
)

// peerBundle is the public part of a peer disk.
type peerBundle struct {
	Name string `json:"name"`
	CA   string `json:"ca"`   // EncodeKey of the CA's public key
	Cert []byte `json:"cert"` // DER certificate for the seed's public key, signed by CA
}

// Issue makes a fresh key and certificate for the VM called name and returns
// the peer disk image (PeerDiskSize bytes) that carries them to the guest, in
// protected memory. The caller writes it out and Destroys it.
func (ca *PeerCA) Issue(name string) (*secret.Buffer, error) {
	if ca == nil || ca.key == nil {
		return nil, errors.New("chansec: no end-to-end CA key")
	}
	if !validVMName(name) {
		return nil, errors.New("chansec: bad peer name")
	}
	disk, err := secret.New(PeerDiskSize)
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			disk.Destroy()
		}
	}()
	d := disk.Bytes()
	copy(d, peerMagic)
	seed := d[peerSeedOff:peerJSONOff]
	if _, err := rand.Read(seed); err != nil {
		return nil, err
	}
	key, err := keyFromSeed(seed)
	if err != nil {
		return nil, err
	}
	defer key.Destroy()
	priv, err := newBufSigner(key)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 63))
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		DNSNames:     []string{name},
		// Validity is never checked (guest clocks can be wrong at boot); the
		// CA's lifetime bounds every certificate instead.
		NotBefore: now.Add(-24 * time.Hour),
		NotAfter:  now.Add(10 * 365 * 24 * time.Hour),
		KeyUsage:  x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{
			x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth,
		},
	}
	// The issuer is only a label; peers check the signature against the
	// CA key they were given, not a chain.
	parent := &x509.Certificate{SerialNumber: big.NewInt(1)}
	caSigner, err := newBufSigner(ca.key)
	if err != nil {
		return nil, err
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, priv.Public(), caSigner)
	if err != nil {
		return nil, err
	}
	body, err := json.Marshal(peerBundle{Name: name, CA: EncodeKey(ca.Public), Cert: der})
	if err != nil {
		return nil, err
	}
	if peerJSONOff+len(body) > PeerDiskSize {
		return nil, errors.New("chansec: peer bundle too large")
	}
	copy(d[peerJSONOff:], body)
	ok = true
	return disk, nil
}

// Peer is a VM's end-to-end identity, as the agent loads it from its peer
// disk. Its private key sits in a secret.Buffer (locked, not dumped) for the
// life of the agent.
type Peer struct {
	Name string
	CA   channelkey.PublicKey
	key  *secret.Buffer
	cert tls.Certificate
}

// ParsePeerDisk reads a peer disk image made by Issue. It copies the key into
// protected memory of its own; the caller wipes disk.
func ParsePeerDisk(disk []byte) (*Peer, error) {
	if len(disk) < peerJSONOff || string(disk[:len(peerMagic)]) != peerMagic {
		return nil, errors.New("chansec: not a peer disk")
	}
	rest := bytes.TrimRight(disk[peerJSONOff:], "\x00")
	var b peerBundle
	if err := strictjson.Unmarshal(rest, &b); err != nil {
		return nil, fmt.Errorf("chansec: peer disk: %w", err)
	}
	ca, err := DecodeKey(b.CA)
	if err != nil {
		return nil, err
	}
	leaf, err := checkPeerCert(b.Cert, ca, b.Name)
	if err != nil {
		return nil, fmt.Errorf("chansec: peer disk: %w", err)
	}
	key, err := keyFromSeed(disk[peerSeedOff:peerJSONOff])
	if err != nil {
		return nil, err
	}
	priv, err := newBufSigner(key)
	if err != nil {
		key.Destroy()
		return nil, err
	}
	if leafKey, ok := channelkey.FromCrypto(leaf.PublicKey); !ok || !leafKey.Equal(priv.pub) {
		key.Destroy()
		return nil, errors.New("chansec: peer disk: certificate is for another key")
	}
	return &Peer{Name: b.Name, CA: ca, key: key, cert: tls.Certificate{Certificate: [][]byte{b.Cert}, PrivateKey: priv, Leaf: leaf}}, nil
}

// ErrWrongPeer means the other end has no certificate from our peer CA for
// the VM we expected.
var ErrWrongPeer = errors.New("chansec: peer is not the expected VM")

// checkPeerCert parses der and checks that ca signed it for exactly name.
func checkPeerCert(der []byte, ca channelkey.PublicKey, name string) (*x509.Certificate, error) {
	c, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	k, ok := channelkey.FromCrypto(c.PublicKey)
	if !ok || len(k) != channelkey.PublicKeySize || c.SignatureAlgorithm != x509.MLDSA65 {
		return nil, ErrWrongPeer
	}
	if !channelkey.Verify(ca, c.RawTBSCertificate, c.Signature) {
		return nil, ErrWrongPeer
	}
	if len(c.DNSNames) != 1 || c.DNSNames[0] != name {
		return nil, ErrWrongPeer
	}
	return c, nil
}

func (p *Peer) config(want string) *tls.Config {
	return RequireHybrid(&tls.Config{
		Certificates: []tls.Certificate{p.cert},
		// Replaced by the CA and name check below; TLS still verifies the
		// handshake signature against the presented key.
		InsecureSkipVerify: true,
		ClientAuth:         tls.RequireAnyClientCert,
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			if len(raw) != 1 {
				return errors.New("chansec: peer must present exactly one certificate")
			}
			_, err := checkPeerCert(raw[0], p.CA, want)
			return err
		},
	})
}

// Client starts an end-to-end session to the VM called want over c, which the
// router has already connected to it. c is closed on failure.
func (p *Peer) Client(c net.Conn, want string, timeout time.Duration) (*tls.Conn, error) {
	return handshake(tls.Client(c, p.config(want)), c, timeout)
}

// Server accepts an end-to-end session from the VM called want over c. c is
// closed on failure.
func (p *Peer) Server(c net.Conn, want string, timeout time.Duration) (*tls.Conn, error) {
	return handshake(tls.Server(c, p.config(want)), c, timeout)
}
