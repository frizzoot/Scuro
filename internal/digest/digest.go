// Package digest is the one implementation of file SHA-256 used wherever
// Scuro pins or checks a file: image manifests, the guest measurement, image
// builds and VM imports. It streams the file, so size is bounded only by the
// caller's own checks.
package digest

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
)

// File returns the SHA-256 of the file at path.
func File(path string) ([32]byte, error) {
	var sum [32]byte
	f, err := os.Open(path)
	if err != nil {
		return sum, err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return sum, err
	}
	copy(sum[:], h.Sum(nil))
	return sum, nil
}

// FileHex returns the SHA-256 of the file at path as lower-case hex.
func FileHex(path string) (string, error) {
	sum, err := File(path)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(sum[:]), nil
}
