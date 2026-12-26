package vaultbackup

import (
	"bytes"
	"crypto/hpke"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

const (
	// Version is the backup manifest version, independent of the vault disk.
	Version         = 2
	identityHeader  = "scuro-vault-identity-v1\n"
	recipientHeader = "scuro-vault-recipient-v1\n"
	recoveryHeader  = "scuro-vault-recovery-v1\n\x64\x7a\x00\x01\x00\x02"
	recoveryDomain  = "scuro-vault-recovery-v1\x00"
	encSize         = 1120
	tagSize         = 16
)

// GenerateKeys returns the private recovery key file, public recovery key file and
// public fingerprint. The caller owns the identity bytes and should clear them.
func GenerateKeys() (identity []byte, recipient, fingerprint string, err error) {
	key, err := hpke.MLKEM768X25519().GenerateKey()
	if err != nil {
		return nil, "", "", err
	}
	seed, err := key.Bytes()
	if err != nil {
		return nil, "", "", err
	}
	defer clear(seed)
	identity = base64.StdEncoding.AppendEncode([]byte(identityHeader), seed)
	pub := key.PublicKey()
	return append(identity, '\n'),
		recipientHeader + base64.StdEncoding.EncodeToString(pub.Bytes()) + "\n",
		recipientFingerprint(pub), nil
}

func decodeKey(data []byte, header string, size int) ([]byte, error) {
	body, ok := bytes.CutPrefix(data, []byte(header))
	if !ok || len(body) != base64.StdEncoding.EncodedLen(size)+1 ||
		body[len(body)-1] != '\n' || bytes.ContainsAny(body[:len(body)-1], "\r\n") {
		return nil, errors.New("vault backup: invalid recovery key file")
	}
	key := make([]byte, base64.StdEncoding.DecodedLen(len(body)-1))
	n, err := base64.StdEncoding.Strict().Decode(key, body[:len(body)-1])
	if err != nil || n != size {
		clear(key)
		return nil, errors.New("vault backup: invalid recovery key file")
	}
	return key[:n], nil
}

func parseRecipient(data string) (hpke.PublicKey, error) {
	raw, err := decodeKey([]byte(data), recipientHeader, 1216)
	if err != nil {
		return nil, err
	}
	pub, err := hpke.MLKEM768X25519().NewPublicKey(raw)
	if err != nil {
		return nil, errors.New("vault backup: invalid public recovery key")
	}
	return pub, nil
}

func ValidRecipient(s string) bool {
	_, err := parseRecipient(s)
	return err == nil
}

func parseIdentity(data []byte) (hpke.PrivateKey, error) {
	seed, err := decodeKey(data, identityHeader, 32)
	if err != nil {
		return nil, err
	}
	defer clear(seed)
	// The HPKE key takes a copy of the serialized seed.
	return hpke.MLKEM768X25519().NewPrivateKey(seed)
}

// ValidateIdentity checks the bounded on-disk encoding of a private recovery key.
func ValidateIdentity(data []byte) error {
	seed, err := decodeKey(data, identityHeader, 32)
	clear(seed)
	return err
}

func recipientFingerprint(pub hpke.PublicKey) string {
	sum := sha256.Sum256(append([]byte("scuro-vault-recipient-v1\x00"), pub.Bytes()...))
	return hex.EncodeToString(sum[:16])
}

func recoveryInfo(m Manifest) []byte {
	// Write and Inspect validate the name and supply a canonical disk digest
	// before the recovery package is sealed or opened.
	info := append([]byte(recoveryDomain), byte(len(m.Name)))
	info = append(info, m.Name...)
	info, _ = hex.AppendDecode(info, []byte(m.DiskSHA256))
	return info
}

func sealRecovery(m Manifest, pub hpke.PublicKey, plain []byte) ([]byte, error) {
	if len(plain) > MaxKeys-len(recoveryHeader)-encSize-tagSize {
		return nil, errors.New("vault backup: key package exceeds its limit")
	}
	sealed, err := hpke.Seal(pub, hpke.HKDFSHA256(), hpke.AES256GCM(), recoveryInfo(m), plain)
	if err != nil {
		return nil, errors.New("vault backup: cannot encrypt the recovery package")
	}
	return append([]byte(recoveryHeader), sealed...), nil
}

func validRecovery(data []byte) bool {
	return len(data) >= len(recoveryHeader)+encSize+tagSize && len(data) <= MaxKeys &&
		bytes.HasPrefix(data, []byte(recoveryHeader))
}

func openRecovery(m Manifest, key hpke.PrivateKey, data []byte) ([]byte, error) {
	if !validRecovery(data) {
		return nil, errors.New("vault backup: invalid recovery package")
	}
	if len(m.RecipientFingerprint) != 32 || strings.Trim(m.RecipientFingerprint, "0123456789abcdef") != "" {
		return nil, errors.New("vault backup: invalid fingerprint of the recovery key")
	}
	if m.RecipientFingerprint != recipientFingerprint(key.PublicKey()) {
		return nil, fmt.Errorf("vault backup: this backup was made for the public recovery key with fingerprint %s", m.RecipientFingerprint)
	}
	plain, err := hpke.Open(key, hpke.HKDFSHA256(), hpke.AES256GCM(), recoveryInfo(m), data[len(recoveryHeader):])
	if err != nil {
		return nil, errors.New("vault backup: the recovery package could not be decrypted")
	}
	return plain, nil
}
