package chansec

import (
	"crypto"
	"crypto/mldsa"
	"errors"
	"io"

	"scuro/internal/channelkey"
	"scuro/internal/secret"
)

// bufSigner keeps the seed in locked memory and expands it only for a call.
type bufSigner struct {
	key    *secret.Buffer
	pub    channelkey.PublicKey
	parsed *mldsa.PublicKey
}

func newBufSigner(key *secret.Buffer) (*bufSigner, error) {
	if key == nil || key.Len() != channelkey.SeedSize {
		return nil, errors.New("chansec: bad private key")
	}
	priv, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), key.Bytes())
	if err != nil {
		return nil, err
	}
	pub := priv.PublicKey()
	return &bufSigner{key: key, pub: pub.Bytes(), parsed: pub}, nil
}

func (s *bufSigner) Public() crypto.PublicKey { return s.parsed }

func (s *bufSigner) Sign(r io.Reader, msg []byte, opts crypto.SignerOpts) ([]byte, error) {
	if s.key.Len() != channelkey.SeedSize {
		return nil, errors.New("chansec: the key was destroyed")
	}
	key, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), s.key.Bytes())
	if err != nil {
		return nil, err
	}
	return key.Sign(r, msg, opts)
}
