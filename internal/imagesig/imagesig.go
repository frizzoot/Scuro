// Package imagesig signs and verifies image manifests with Ed25519 and ML-DSA-65.
//
// The signature covers the exact manifest bytes and the image name, so a
// manifest cannot be edited, nor installed under another image's name.
// The manifest in turn pins the kernel (SHA-256) and the root filesystem
// (dm-verity root hash), so a valid signature covers everything the
// helper hands to QEMU.
//
// File formats are one line of text each:
//
//	public key:  scuro-image-pubkey-v2 <Ed25519 key> <ML-DSA key>
//	private key: scuro-image-privkey-v2 <Ed25519 seed> <ML-DSA seed>
//	signature:   scuro-image-sig-v2 <key id> <Ed25519 signature> <ML-DSA signature>
//
// The key id hashes both public keys with a separate domain prefix.
package imagesig

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

const (
	pubTag  = "scuro-image-pubkey-v2"
	privTag = "scuro-image-privkey-v2"
	sigTag  = "scuro-image-sig-v2"
	domain  = "scuro-image-manifest-v1"
	// volumeDomain keeps an image signature from passing as a volume's, and
	// the other way round, even under the same name.
	volumeDomain  = "scuro-volume-manifest-v1"
	kernelDomain  = "scuro-kernel-manifest-v1"
	releaseDomain = "scuro-release-checksums-v1"
	recipeDomain  = "scuro-image-recipe-v1"
	// MaxSignatureFile bounds the complete text encoding of both signatures.
	MaxSignatureFile = 8 << 10
)

// PublicKey is a trusted image signing key.
type PublicKey struct {
	ID  string
	Key ed25519.PublicKey
	PQ  *mldsa.PublicKey
	// Scope limits the image names this key may sign: each entry is an exact
	// name, or a prefix ending in "*". Empty means any name (the usual case
	// for your own key). Set it for a key you trust only for one publisher's
	// images, so it cannot sign over your own.
	Scope []string
	// VolumeOnly limits this trusted key to the volume signature domain.
	VolumeOnly bool
}

// Allows reports whether the key may sign an image or volume called name.
func (k PublicKey) Allows(name string) bool {
	if len(k.Scope) == 0 {
		return true
	}
	for _, p := range k.Scope {
		if p == name || (strings.HasSuffix(p, "*") && strings.HasPrefix(name, strings.TrimSuffix(p, "*"))) {
			return true
		}
	}
	return false
}

// ValidScope reports whether p is a usable scope entry: an image name, or a
// prefix of one followed by "*". A bare "*" means any name, which is what
// leaving the scope out already says, so it is refused.
func ValidScope(p string) error {
	if p == "" || p == "*" || len(p) > 64 {
		return fmt.Errorf("bad scope entry %q", p)
	}
	for i := 0; i < len(p); i++ {
		c := p[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.' || (c == '*' && i == len(p)-1)) {
			return fmt.Errorf("bad scope entry %q (lowercase letters, digits, - _ . and a final *)", p)
		}
	}
	return nil
}

// PrivateKey holds the two signing keys behind one format.
type PrivateKey struct {
	classic ed25519.PrivateKey
	pqSeed  [32]byte
	public  PublicKey
}

func (k *PrivateKey) Public() PublicKey { return k.public }

// Destroy clears the privately owned key material.
func (k *PrivateKey) Destroy() {
	if k != nil {
		clear(k.classic)
		clear(k.pqSeed[:])
		k.classic = nil
	}
}

// KeyID names the pair, so replacing either public half changes trust.
func KeyID(pub PublicKey) string {
	h := sha256.New()
	h.Write([]byte("scuro-artifact-key-v2\x00"))
	h.Write(pub.Key)
	h.Write(pub.PQ.Bytes())
	return hex.EncodeToString(h.Sum(nil))
}

// MarshalPublic encodes a publisher public key for a trust directory.
func MarshalPublic(pub PublicKey) []byte {
	return fmt.Appendf(nil, "%s %s %s\n", pubTag,
		base64.StdEncoding.EncodeToString(pub.Key),
		base64.StdEncoding.EncodeToString(pub.PQ.Bytes()))
}

// Generate makes a new key pair as file contents.
func Generate() (pubFile, privFile []byte, err error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	defer clear(priv)
	pq, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return nil, nil, err
	}
	pubFile = MarshalPublic(PublicKey{Key: pub, PQ: pq.PublicKey()})
	classicSeed, pqSeed := priv.Seed(), pq.Bytes()
	defer clear(classicSeed)
	defer clear(pqSeed)
	privFile = append([]byte(privTag), ' ')
	privFile = base64.StdEncoding.AppendEncode(privFile, classicSeed)
	privFile = append(privFile, ' ')
	privFile = base64.StdEncoding.AppendEncode(privFile, pqSeed)
	return pubFile, append(privFile, '\n'), nil
}

func field(data []byte, tag string, n int) ([]string, error) {
	f := strings.Fields(string(data))
	if len(f) != n+1 || f[0] != tag {
		return nil, fmt.Errorf("not a %s file", tag)
	}
	return f[1:], nil
}

// ParsePublic reads a public key file: the key line, then optionally lines
// of the form "scope NAME..." or "usage volume". Blank lines and lines
// starting with # are ignored; any other line is an error, so a key file the
// code does not understand is never trusted wider than it says.
func ParsePublic(data []byte) (PublicKey, error) {
	lines := strings.Split(string(data), "\n")
	first := -1
	for i, l := range lines {
		if t := strings.TrimSpace(l); t != "" && !strings.HasPrefix(t, "#") {
			first = i
			break
		}
	}
	if first < 0 {
		return PublicKey{}, fmt.Errorf("not a %s file", pubTag)
	}
	f, err := field([]byte(lines[first]), pubTag, 2)
	if err != nil {
		return PublicKey{}, err
	}
	k, err := base64.StdEncoding.Strict().DecodeString(f[0])
	if err != nil || len(k) != ed25519.PublicKeySize {
		return PublicKey{}, errors.New("bad public key")
	}
	pqBytes, err := base64.StdEncoding.Strict().DecodeString(f[1])
	if err != nil {
		return PublicKey{}, errors.New("bad ML-DSA public key encoding")
	}
	pq, err := mldsa.NewPublicKey(mldsa.MLDSA65(), pqBytes)
	if err != nil {
		return PublicKey{}, errors.New("bad ML-DSA public key")
	}
	key := PublicKey{Key: k, PQ: pq}
	key.ID = KeyID(key)
	for _, l := range lines[first+1:] {
		t := strings.TrimSpace(l)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		if t == "usage volume" {
			key.VolumeOnly = true
			continue
		}
		words := strings.Fields(t)
		if words[0] != "scope" || len(words) < 2 {
			return PublicKey{}, fmt.Errorf("unknown line %q in a public key file (expected: scope NAME... or usage volume)", t)
		}
		for _, p := range words[1:] {
			if err := ValidScope(p); err != nil {
				return PublicKey{}, err
			}
			key.Scope = append(key.Scope, p)
		}
	}
	return key, nil
}

// ParsePrivate reads a private key file.
func ParsePrivate(data []byte) (*PrivateKey, error) {
	fields := bytes.Fields(data)
	if len(fields) != 3 || !bytes.Equal(fields[0], []byte(privTag)) {
		return nil, fmt.Errorf("not a %s file", privTag)
	}
	var seedClassic, seedPQ [33]byte
	defer clear(seedClassic[:])
	defer clear(seedPQ[:])
	for i, seed := range [][]byte{seedClassic[:], seedPQ[:]} {
		if len(fields[i+1]) != base64.StdEncoding.EncodedLen(32) {
			return nil, errors.New("bad private key")
		}
		n, err := base64.StdEncoding.Strict().Decode(seed, fields[i+1])
		if err != nil || n != 32 {
			return nil, errors.New("bad private key")
		}
	}
	pq, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seedPQ[:32])
	if err != nil {
		return nil, err
	}
	key := &PrivateKey{classic: ed25519.NewKeyFromSeed(seedClassic[:32])}
	copy(key.pqSeed[:], seedPQ[:32])
	key.public = PublicKey{Key: key.classic.Public().(ed25519.PublicKey), PQ: pq.PublicKey()}
	key.public.ID = KeyID(key.public)
	return key, nil
}

func message(domain, name string, manifest []byte) []byte {
	m := make([]byte, 0, len(domain)+len(name)+len(manifest)+2)
	m = append(m, domain...)
	m = append(m, 0)
	m = append(m, name...)
	m = append(m, 0)
	return append(m, manifest...)
}

// Sign returns the signature file for an image's manifest.
func Sign(priv *PrivateKey, name string, manifest []byte) []byte {
	return sign(domain, priv, name, manifest)
}

// SignVolume returns the signature file for a data volume's manifest.
func SignVolume(priv *PrivateKey, name string, manifest []byte) []byte {
	return sign(volumeDomain, priv, name, manifest)
}

// SignKernel signs a CPU/GPU release, independently of image and volume trust.
func SignKernel(priv *PrivateKey, kind string, manifest []byte) []byte {
	return sign(kernelDomain, priv, kind, manifest)
}

// SignRelease binds the exact checksum-manifest bytes to the release domain.
func SignRelease(priv *PrivateKey, sums []byte) []byte {
	return sign(releaseDomain, priv, "release", sums)
}

// SignRecipe signs the record of how an image was built.
func SignRecipe(priv *PrivateKey, name string, record []byte) []byte {
	return sign(recipeDomain, priv, name, record)
}

func sign(domain string, priv *PrivateKey, name string, manifest []byte) []byte {
	msg := message(domain, name, manifest)
	sig := ed25519.Sign(priv.classic, msg)
	pq, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), priv.pqSeed[:])
	if err != nil {
		panic("imagesig: validated ML-DSA seed rejected: " + err.Error())
	}
	pqSig, err := pq.SignDeterministic(msg, &mldsa.Options{Context: domain})
	if err != nil {
		panic("imagesig: fixed ML-DSA signing context rejected: " + err.Error())
	}
	return fmt.Appendf(nil, "%s %s %s %s\n", sigTag, priv.public.ID,
		base64.StdEncoding.EncodeToString(sig), base64.StdEncoding.EncodeToString(pqSig))
}

// Signer returns the id of the key that a signature file names. It proves
// nothing: Verify does.
func Signer(sigFile []byte) string {
	f, err := field(sigFile, sigTag, 3)
	if err != nil {
		return ""
	}
	return f[0]
}

// Verify checks a signature file against the trusted keys and returns the
// id of the key that signed it.
func Verify(keys []PublicKey, name string, manifest, sigFile []byte) (string, error) {
	return verify(domain, keys, name, manifest, sigFile)
}

// VerifyVolume is Verify for a data volume's manifest.
func VerifyVolume(keys []PublicKey, name string, manifest, sigFile []byte) (string, error) {
	return verify(volumeDomain, keys, name, manifest, sigFile)
}

// VerifyKernel checks a kernel-domain signature and the key's kind scope.
func VerifyKernel(keys []PublicKey, kind string, manifest, sigFile []byte) (string, error) {
	return verify(kernelDomain, keys, kind, manifest, sigFile)
}

func VerifyRelease(key PublicKey, sums, signature []byte) (string, error) {
	return verify(releaseDomain, []PublicKey{key}, "release", sums, signature)
}

// VerifyRecipe is Verify for the record of how an image was built.
func VerifyRecipe(keys []PublicKey, name string, record, sigFile []byte) (string, error) {
	return verify(recipeDomain, keys, name, record, sigFile)
}

func verify(domain string, keys []PublicKey, name string, manifest, sigFile []byte) (string, error) {
	if len(keys) == 0 {
		return "", errors.New("no trusted image keys")
	}
	if len(sigFile) > MaxSignatureFile {
		return "", errors.New("signature file exceeds its size limit")
	}
	f, err := field(sigFile, sigTag, 3)
	if err != nil {
		return "", err
	}
	sig, err := base64.StdEncoding.Strict().DecodeString(f[1])
	if err != nil || len(sig) != ed25519.SignatureSize {
		return "", errors.New("bad signature encoding")
	}
	pqSig, err := base64.StdEncoding.Strict().DecodeString(f[2])
	if err != nil || len(pqSig) != mldsa.MLDSA65SignatureSize {
		return "", errors.New("bad ML-DSA signature encoding")
	}
	msg := message(domain, name, manifest)
	var outOfScope *PublicKey
	for i, k := range keys {
		if k.ID == f[0] && k.PQ != nil && len(k.Key) == ed25519.PublicKeySize && ed25519.Verify(k.Key, msg, sig) &&
			mldsa.Verify(k.PQ, msg, pqSig, &mldsa.Options{Context: domain}) == nil {
			if k.VolumeOnly && domain != volumeDomain {
				continue
			}
			if k.Allows(name) {
				return k.ID, nil
			}
			outOfScope = &keys[i]
		}
	}
	if outOfScope != nil {
		return "", fmt.Errorf("key %s is trusted only for %s, not for %q", outOfScope.ID, strings.Join(outOfScope.Scope, " "), name)
	}
	return "", fmt.Errorf("signature by key %s does not verify against any trusted key", f[0])
}

// MaxKeyFile bounds a public key file: two keys and a list of names.
const MaxKeyFile = 64 << 10

func readKeyFile(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if st, err := f.Stat(); err != nil {
		return nil, err
	} else if !st.Mode().IsRegular() || st.Size() > MaxKeyFile {
		return nil, fmt.Errorf("%s is not a public key file", path)
	}
	data, err := io.ReadAll(io.LimitReader(f, MaxKeyFile+1))
	if len(data) > MaxKeyFile {
		return nil, errors.New("public key file too large")
	}
	return data, err
}

// ReadPublicFile reads a bounded, regular public key file.
func ReadPublicFile(path string) (PublicKey, error) {
	data, err := readKeyFile(path)
	if err != nil {
		return PublicKey{}, err
	}
	return ParsePublic(data)
}

// LoadDir reads every *.pub file in dir. The caller decides whether the
// directory itself is trustworthy (ownership, permissions).
func LoadDir(dir string, check func(path string) error) ([]PublicKey, error) {
	entries, err := os.ReadDir(dir) // sorted by name
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	var keys []PublicKey
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".pub") {
			continue
		}
		p := filepath.Join(dir, e.Name())
		if check != nil {
			if err := check(p); err != nil {
				return nil, err
			}
		}
		k, err := ReadPublicFile(p)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", p, err)
		}
		keys = append(keys, k)
	}
	return keys, nil
}
