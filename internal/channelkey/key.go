// Package channelkey represents ML-DSA-65 public keys on Scuro's wire and
// converts them to the standard library's TLS and X.509 key type.
package channelkey

import (
	"bytes"
	"crypto"
	"crypto/mldsa"
)

const (
	SeedSize      = 32
	PublicKeySize = mldsa.MLDSA65PublicKeySize
	SignatureSize = mldsa.MLDSA65SignatureSize
)

type PublicKey []byte

func (k PublicKey) Equal(other PublicKey) bool { return bytes.Equal(k, other) }

func (k PublicKey) Crypto() (*mldsa.PublicKey, error) {
	return mldsa.NewPublicKey(mldsa.MLDSA65(), k)
}

func FromCrypto(key crypto.PublicKey) (PublicKey, bool) {
	pub, ok := key.(*mldsa.PublicKey)
	if !ok || pub.Parameters() != mldsa.MLDSA65() {
		return nil, false
	}
	return pub.Bytes(), true
}

func GenerateKey() (PublicKey, *mldsa.PrivateKey, error) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return nil, nil, err
	}
	return key.PublicKey().Bytes(), key, nil
}

func Verify(pub PublicKey, msg, signature []byte) bool {
	key, err := pub.Crypto()
	return err == nil && mldsa.Verify(key, msg, signature, nil) == nil
}
