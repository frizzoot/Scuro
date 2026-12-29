package chansec

import (
	"bytes"
	"crypto"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"

	"scuro/internal/channelkey"
	"scuro/internal/secret"
)

// The router's key can live in the root helper instead of the daemon. The
// helper (RouterKey) holds the private half in locked memory and signs; the
// daemon (NewRemoteIdentity) holds only the public half and asks the helper to
// sign each handshake. A compromised daemon can use the key while it runs but
// cannot copy it out.
//
// The helper must not become a general signing service. ML-DSA in TLS 1.3
// signs one fixed shape: 64 spaces, a context string, a zero byte, and the
// handshake transcript hash. RouterKey signs that shape and nothing else, so
// it cannot be asked to sign data, certificates or anything from another
// protocol.

// Context strings of a TLS 1.3 CertificateVerify (RFC 8446, section 4.4.3).
const (
	serverVerifyContext = "TLS 1.3, server CertificateVerify"
	clientVerifyContext = "TLS 1.3, client CertificateVerify"
)

// CheckSignInput reports whether msg has exactly the shape of a TLS 1.3
// CertificateVerify input: 64 spaces, the server or client context string, a
// zero byte, then a 32-byte (SHA-256) or 48-byte (SHA-384) transcript hash.
// Anything else is refused.
func CheckSignInput(msg []byte) error {
	spaces := bytes.Repeat([]byte{0x20}, 64)
	if !bytes.HasPrefix(msg, spaces) {
		return errors.New("chansec: not a TLS 1.3 CertificateVerify input")
	}
	rest := msg[64:]
	for _, ctx := range []string{serverVerifyContext, clientVerifyContext} {
		if !bytes.HasPrefix(rest, []byte(ctx)) {
			continue
		}
		rest = rest[len(ctx):]
		if len(rest) < 1 || rest[0] != 0 {
			break
		}
		if n := len(rest) - 1; n != 32 && n != 48 {
			break
		}
		return nil
	}
	return errors.New("chansec: not a TLS 1.3 CertificateVerify input")
}

// RouterKey is the router's ML-DSA-65 key and certificate, held in protected
// memory by the helper. It is made fresh each time the helper starts.
type RouterKey struct {
	Public channelkey.PublicKey
	// Cert is the self-signed certificate (DER) that carries Public.
	Cert []byte
	key  *secret.Buffer
}

// NewRouterKey makes a fresh router key. name only labels the certificate.
func NewRouterKey(name string) (*RouterKey, error) {
	key, err := newKey()
	if err != nil {
		return nil, err
	}
	signer, err := newBufSigner(key)
	if err != nil {
		key.Destroy()
		return nil, err
	}
	pub := signer.pub
	der, err := selfSignedCert(name, pub, signer)
	if err != nil {
		key.Destroy()
		return nil, err
	}
	return &RouterKey{Public: pub, Cert: der, key: key}, nil
}

// peerKeyMagic starts a persistent key file: the magic, then the 32-byte seed.
const peerKeyMagic = "SCURO-PEERKEY-2\n"

// LoadOrCreateKey returns the key kept in the file at path, making the file
// (mode 0600, the directory must exist) with a fresh key the first time. Unlike
// NewRouterKey the key survives restarts, for an identity other hosts pin. It
// refuses a file that anyone but its owner can read or write. name only labels
// the certificate, which is made fresh each time; the public key is what stays.
func LoadOrCreateKey(path, name string) (*RouterKey, error) {
	seed := make([]byte, channelkey.SeedSize)
	defer secret.Wipe(seed)
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	var b []byte
	if err == nil {
		st, e := f.Stat()
		if e != nil {
			f.Close()
			return nil, e
		}
		if !st.Mode().IsRegular() || st.Mode().Perm()&0o077 != 0 || st.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
			f.Close()
			return nil, fmt.Errorf("chansec: %s must be a private regular key file owned by the helper", path)
		}
		b, err = io.ReadAll(io.LimitReader(f, int64(len(peerKeyMagic)+channelkey.SeedSize+1)))
		f.Close()
	}
	defer secret.Wipe(b)
	switch {
	case errors.Is(err, os.ErrNotExist):
		if _, err := rand.Read(seed); err != nil {
			return nil, err
		}
		// The whole key under its final name, or nothing: half a file would stop
		// every later start. A new file of a start that was cut short is no key yet.
		staged := path + ".new"
		if err := os.Remove(staged); err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		f, err := os.OpenFile(staged, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return nil, err
		}
		payload := append([]byte(peerKeyMagic), seed...)
		_, werr := f.Write(payload)
		secret.Wipe(payload)
		if werr == nil {
			werr = f.Sync()
		}
		if cerr := f.Close(); werr == nil {
			werr = cerr
		}
		if werr == nil {
			werr = os.Link(staged, path) // never over a key that is there
		}
		os.Remove(staged)
		if werr != nil {
			return nil, werr
		}
		d, err := os.Open(filepath.Dir(path))
		if err != nil {
			return nil, err
		}
		err = d.Sync()
		d.Close()
		if err != nil {
			return nil, err
		}
	case err != nil:
		return nil, err
	default:
		if len(b) != len(peerKeyMagic)+channelkey.SeedSize || string(b[:len(peerKeyMagic)]) != peerKeyMagic {
			return nil, fmt.Errorf("chansec: %s is not a key file", path)
		}
		copy(seed, b[len(peerKeyMagic):])
	}
	key, err := keyFromSeed(seed)
	if err != nil {
		return nil, err
	}
	signer, err := newBufSigner(key)
	if err != nil {
		key.Destroy()
		return nil, err
	}
	der, err := selfSignedCert(name, signer.pub, signer)
	if err != nil {
		key.Destroy()
		return nil, err
	}
	return &RouterKey{Public: signer.pub, Cert: der, key: key}, nil
}

// Sign signs msg if, and only if, CheckSignInput accepts it.
func (k *RouterKey) Sign(msg []byte) ([]byte, error) {
	if k == nil || k.key == nil {
		return nil, errors.New("chansec: no router key")
	}
	if err := CheckSignInput(msg); err != nil {
		return nil, err
	}
	if k.key.Len() != channelkey.SeedSize {
		return nil, errors.New("chansec: the key was destroyed")
	}
	priv, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), k.key.Bytes())
	if err != nil {
		return nil, err
	}
	return priv.Sign(nil, msg, nil)
}

// remoteSigner is a crypto.Signer whose private key is somewhere else.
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
		return nil, errors.New("chansec: ML-DSA signs the whole message")
	}
	sig, err := r.sign(msg)
	if err != nil {
		return nil, err
	}
	if len(sig) != channelkey.SignatureSize || !channelkey.Verify(r.pub, msg, sig) {
		return nil, errors.New("chansec: the signer returned a bad signature")
	}
	return sig, nil
}

// NewRemoteIdentity makes an Identity whose private key stays with whoever
// answers sign (the helper). pub and cert come from the helper's RouterKey.
// A failed or wrong signature fails the handshake, so a helper that goes away
// stops new streams instead of letting them through.
func NewRemoteIdentity(pub channelkey.PublicKey, cert []byte, sign func(msg []byte) ([]byte, error)) (*Identity, error) {
	if len(pub) != channelkey.PublicKeySize || len(cert) == 0 || sign == nil {
		return nil, errors.New("chansec: bad remote identity")
	}
	if err := checkCertKey(cert, pub); err != nil {
		return nil, err
	}
	return &Identity{Public: pub, cert: tls.Certificate{Certificate: [][]byte{cert}, PrivateKey: &remoteSigner{pub: pub, sign: sign}}}, nil
}

// checkCertKey makes sure cert carries exactly pub.
func checkCertKey(cert []byte, pub channelkey.PublicKey) error {
	c, err := x509.ParseCertificate(cert)
	if err != nil {
		return err
	}
	k, ok := channelkey.FromCrypto(c.PublicKey)
	if !ok || !k.Equal(pub) {
		return fmt.Errorf("chansec: the certificate does not carry the router key")
	}
	return nil
}
