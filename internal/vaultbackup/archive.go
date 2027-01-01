// Package vaultbackup implements stopped-vault backup files. The disk remains
// encrypted in its original format; HPKE protects its TPM state and manifest.
package vaultbackup

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"scuro/internal/arch"
	"scuro/internal/policy"
	"scuro/internal/strictjson"
	"scuro/internal/vaultformat"
)

const (
	MaxManifest = 64 << 10
	MaxKeys     = 4 << 20
	MaxState    = 2 << 20
	MaxFiles    = 16
	MaxDisk     = int64(1 << 40)
)

// Boot describes the boot that initialized a vault, not a promise it can boot
// under the destination host's current trust and rollback rules.
type Boot struct {
	Image          string `json:"image"`
	ManifestDigest string `json:"manifest_digest"`
	Cmdline        string `json:"cmdline"`
	// Architecture is that of the host: see package arch.
	Architecture string `json:"architecture,omitempty"`
}

// NewBoot describes a boot on this host.
func NewBoot(image, manifestDigest, cmdline string) *Boot {
	return &Boot{Image: image, ManifestDigest: manifestDigest, Cmdline: cmdline, Architecture: arch.Field()}
}

// CheckHost refuses a backup from a host of another architecture. Nothing on
// this host can open its vault.
func (m *Manifest) CheckHost() error {
	var from string
	if m.Boot != nil {
		from = m.Boot.Architecture
	}
	return arch.Check("the backup of the vault "+m.Name, from)
}

// Parts reads the hash of the kernel and the name of the GPU driver volume from
// the command line of the boot. Either is "" when the boot does not name one.
func (b *Boot) Parts() (kernelSHA256, driver string) {
	if b == nil {
		return "", ""
	}
	for _, field := range strings.Fields(b.Cmdline) {
		if digest, ok := strings.CutPrefix(field, "scuro.kernel_sha256="); ok {
			kernelSHA256 = digest
		}
		if mounts, ok := strings.CutPrefix(field, "scuro.volumes="); ok {
			for _, mount := range strings.Split(mounts, ",") {
				if name, ok := strings.CutSuffix(mount, ":/driver"); ok {
					driver = name
				}
			}
		}
	}
	return kernelSHA256, driver
}

type Manifest struct {
	Version              int    `json:"version"`
	Name                 string `json:"name"`
	MiB                  int    `json:"mib"`
	DiskSHA256           string `json:"disk_sha256"`
	RecipientFingerprint string `json:"recipient_fingerprint"`
	Boot                 *Boot  `json:"boot,omitempty"`
}

type StateFile struct {
	Name string `json:"name"`
	Data []byte `json:"data"`
}

type keys struct {
	Manifest Manifest    `json:"manifest"`
	Files    []StateFile `json:"files"`
}

// Write copies the disk once, hashing it as it streams, then encrypts the
// matching TPM state and manifest. The caller must publish only after success.
func Write(w io.Writer, disk io.Reader, m Manifest, files []StateFile, recipient string) (Manifest, error) {
	if err := validateState(files); err != nil {
		return m, err
	}
	if m.Version != Version || !policy.ValidName(m.Name) || m.MiB < 16 || int64(m.MiB) > MaxDisk>>20 {
		return m, errors.New("vault backup: invalid vault settings")
	}
	if err := validateBoot(m.Boot); err != nil {
		return m, err
	}
	pub, err := parseRecipient(recipient)
	if err != nil {
		return m, err
	}
	m.RecipientFingerprint = recipientFingerprint(pub)
	tw := tar.NewWriter(w)
	size := int64(m.MiB) << 20
	if err := entry(tw, "vault.raw", size); err != nil {
		return m, err
	}
	hash := sha256.New()
	head := make([]byte, vaultformat.HeaderSize)
	if _, err := io.ReadFull(disk, head); err != nil {
		return m, err
	}
	if err := encryptedHeader(head); err != nil {
		return m, err
	}
	if _, err := io.CopyN(io.MultiWriter(tw, hash), io.MultiReader(bytes.NewReader(head), disk), size); err != nil {
		return m, err
	}
	m.DiskSHA256 = hex.EncodeToString(hash.Sum(nil))
	manifest, err := json.Marshal(m)
	if err != nil || len(manifest) > MaxManifest {
		return m, errors.New("vault backup: boot requirements are too large")
	}
	plain, err := json.Marshal(keys{Manifest: m, Files: files})
	if err != nil {
		return m, err
	}
	defer clear(plain)
	encrypted, err := sealRecovery(m, pub, plain)
	if err != nil {
		return m, err
	}
	for _, e := range []struct {
		name string
		data []byte
	}{{"manifest.json", manifest}, {"unlock.key", encrypted}} {
		if err := entry(tw, e.name, int64(len(e.data))); err != nil {
			return m, err
		}
		if _, err := tw.Write(e.data); err != nil {
			return m, err
		}
	}
	return m, tw.Close()
}

// A Reserver is a disk writer that wants to know the size of the disk before the
// first byte of it, for example to see whether it fits.
type Reserver interface {
	Reserve(size int64) error
}

// Inspect checks the complete public archive and returns the encrypted key
// package. It does not decrypt it. No archive paths are ever extracted.
func Inspect(r io.Reader, disk io.Writer) (Manifest, []byte, error) {
	fail := func(err error) (Manifest, []byte, error) { return Manifest{}, nil, err }
	tr := tar.NewReader(r)
	h, err := next(tr, "vault.raw", MaxDisk)
	if err != nil {
		return fail(err)
	}
	if h.Size < 16<<20 || h.Size%(1<<20) != 0 {
		return fail(errors.New("vault backup: invalid disk size"))
	}
	size := h.Size
	head := make([]byte, vaultformat.HeaderSize)
	if _, err = io.ReadFull(tr, head); err != nil {
		return fail(err)
	}
	if err := encryptedHeader(head); err != nil {
		return fail(err)
	}
	if d, ok := disk.(Reserver); ok {
		if err := d.Reserve(size); err != nil {
			return fail(err)
		}
	}
	hash := sha256.New()
	if _, err = io.Copy(io.MultiWriter(disk, hash), io.MultiReader(bytes.NewReader(head), tr)); err != nil {
		return fail(err)
	}
	mdata, err := small(tr, "manifest.json", MaxManifest)
	if err != nil {
		return fail(err)
	}
	var m Manifest
	if err := DecodeVersion(mdata, &m, Version); err != nil {
		return fail(err)
	}
	if m.Version != Version {
		return fail(fmt.Errorf("vault backup: unsupported archive version %d", m.Version))
	}
	if !policy.ValidName(m.Name) || m.MiB < 16 || int64(m.MiB) > MaxDisk>>20 || int64(m.MiB)<<20 != size || m.DiskSHA256 != hex.EncodeToString(hash.Sum(nil)) {
		return fail(errors.New("vault backup: disk and manifest do not match"))
	}
	if err := validateBoot(m.Boot); err != nil {
		return fail(err)
	}
	encrypted, err := small(tr, "unlock.key", MaxKeys)
	if err != nil {
		return fail(err)
	}
	fingerprint, err := hex.DecodeString(m.RecipientFingerprint)
	if err != nil || len(fingerprint) != 16 || hex.EncodeToString(fingerprint) != m.RecipientFingerprint || !validRecovery(encrypted) {
		return fail(errors.New("vault backup: invalid recovery package or fingerprint"))
	}
	// This format has exactly three USTAR entries. Validate the last padding
	// and both end blocks explicitly: tar.Reader also accepts a physical EOF
	// without end blocks, which would hide an interrupted final write.
	ending := make([]byte, (512-len(encrypted)%512)%512+1024)
	if _, err := io.ReadFull(r, ending); err != nil || bytes.Count(ending, []byte{0}) != len(ending) {
		return fail(errors.New("vault backup: unexpected extra archive entry or damaged ending"))
	}
	// tar consumes its end markers; reject appended payloads as well.
	if extra, err := io.CopyN(io.Discard, r, 1); extra != 0 || err != io.EOF {
		return fail(errors.New("vault backup: trailing data"))
	}
	return m, encrypted, nil
}

// Read also decrypts and binds the TPM state. disk is a private staging file
// or io.Discard; callers must not publish it until this function succeeds.
func Read(r io.Reader, disk io.Writer, identity []byte) (Manifest, []StateFile, error) {
	fail := func(err error) (Manifest, []StateFile, error) { return Manifest{}, nil, err }
	key, err := parseIdentity(identity)
	if err != nil {
		return fail(err)
	}
	m, encrypted, err := Inspect(r, disk)
	if err != nil {
		return fail(err)
	}
	plain, err := openRecovery(m, key, encrypted)
	if err != nil {
		return fail(err)
	}
	defer clear(plain)
	var k keys
	if err := Decode(plain, &k); err != nil {
		clearState(k.Files)
		return fail(err)
	}
	authenticated, _ := json.Marshal(k.Manifest)
	public, _ := json.Marshal(m)
	if !bytes.Equal(authenticated, public) {
		clearState(k.Files)
		return fail(errors.New("vault backup: the encrypted key package belongs to a different disk or manifest"))
	}
	if err := validateState(k.Files); err != nil {
		clearState(k.Files)
		return fail(err)
	}
	return m, k.Files, nil
}

// Preflight checks a backup file's recovery key without reading its disk. The
// manifest and the recovery package come after the disk, but the first entry's
// size says where they start, so a wrong key or a damaged package fails at once.
// The disk and its hash are still checked by Read, which a restore also runs.
func Preflight(r io.ReaderAt, size int64, identity []byte) (Manifest, error) {
	fail := func(err error) (Manifest, error) { return Manifest{}, err }
	key, err := parseIdentity(identity)
	if err != nil {
		return fail(err)
	}
	h, err := next(tar.NewReader(io.NewSectionReader(r, 0, 512)), "vault.raw", MaxDisk)
	if err != nil {
		return fail(err)
	}
	if h.Size < 16<<20 || h.Size%(1<<20) != 0 {
		return fail(errors.New("vault backup: invalid disk size"))
	}
	start := 512 + (h.Size+511)/512*512
	if start >= size {
		return fail(errors.New("vault backup: the file ends before its recovery package"))
	}
	tr := tar.NewReader(io.NewSectionReader(r, start, size-start))
	mdata, err := small(tr, "manifest.json", MaxManifest)
	if err != nil {
		return fail(err)
	}
	var m Manifest
	if err := DecodeVersion(mdata, &m, Version); err != nil {
		return fail(err)
	}
	if m.Version != Version {
		return fail(fmt.Errorf("vault backup: unsupported archive version %d", m.Version))
	}
	if !policy.ValidName(m.Name) || m.MiB < 16 || int64(m.MiB) > MaxDisk>>20 || int64(m.MiB)<<20 != h.Size {
		return fail(errors.New("vault backup: disk and manifest do not match"))
	}
	if err := validateBoot(m.Boot); err != nil {
		return fail(err)
	}
	encrypted, err := small(tr, "unlock.key", MaxKeys)
	if err != nil {
		return fail(err)
	}
	plain, err := openRecovery(m, key, encrypted)
	if err != nil {
		return fail(err)
	}
	defer clear(plain)
	var k keys
	if err := Decode(plain, &k); err != nil {
		clearState(k.Files)
		return fail(err)
	}
	defer clearState(k.Files)
	authenticated, _ := json.Marshal(k.Manifest)
	public, _ := json.Marshal(m)
	if !bytes.Equal(authenticated, public) {
		return fail(errors.New("vault backup: the encrypted key package belongs to a different disk or manifest"))
	}
	return m, nil
}

func encryptedHeader(b []byte) error {
	h, err := vaultformat.DecodeHeader(b)
	if err != nil {
		return err
	}
	if h.Kind != vaultformat.KindSealed || len(h.Blob) == 0 {
		return errors.New("vault backup: key-only backups require an initialized encrypted vault. Unencrypted vaults are not supported")
	}
	return nil
}

// maxUSTAR is the first size that a USTAR header cannot hold: its size field
// has 11 octal digits, so 8 GiB and more does not fit.
const maxUSTAR = int64(1) << 33

// entry writes the header of one archive entry. Every entry is USTAR, except
// a disk of 8 GiB or more, whose header is GNU: the same 512-byte block, with
// the size in base-256. Either way the entry has exactly one header block, so
// Preflight finds the recovery package from the size alone, and backups of
// smaller vaults stay readable by earlier versions.
func entry(tw *tar.Writer, name string, size int64) error {
	format := tar.FormatUSTAR
	if size >= maxUSTAR {
		format = tar.FormatGNU
	}
	return tw.WriteHeader(&tar.Header{Name: name, Mode: 0600, Size: size, Typeflag: tar.TypeReg, Format: format})
}
func next(tr *tar.Reader, name string, limit int64) (*tar.Header, error) {
	h, err := tr.Next()
	if err != nil {
		return nil, fmt.Errorf("vault backup: missing %s: %w", name, err)
	}
	format := h.Format == tar.FormatUSTAR || (h.Format == tar.FormatGNU && h.Size >= maxUSTAR)
	if h.Name != name || h.Typeflag != tar.TypeReg || !format || h.Linkname != "" || h.Size < 0 || h.Size > limit {
		return nil, fmt.Errorf("vault backup: invalid %s entry", name)
	}
	return h, nil
}
func small(tr *tar.Reader, name string, limit int64) ([]byte, error) {
	if _, err := next(tr, name, limit); err != nil {
		return nil, err
	}
	return io.ReadAll(tr)
}

func validateState(files []StateFile) error {
	total := 0
	seen := map[string]bool{}
	for _, f := range files {
		if f.Name == "" || f.Name == "." || f.Name == ".." || len(f.Name) > 80 || strings.ContainsAny(f.Name, "/\\") || seen[f.Name] {
			return errors.New("vault backup: unsafe or duplicate TPM state name")
		}
		for _, c := range f.Name {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-') {
				return errors.New("vault backup: invalid TPM state name")
			}
		}
		seen[f.Name] = true
		total += len(f.Data)
	}
	if len(files) > MaxFiles || total > MaxState || !seen["tpm2-00.permall"] {
		return errors.New("vault backup: missing or oversized TPM state")
	}
	for _, f := range files {
		if f.Name == "tpm2-00.permall" && len(f.Data) == 0 {
			return errors.New("vault backup: empty TPM state")
		}
	}
	return nil
}

func validateBoot(b *Boot) error {
	if b == nil {
		return nil
	}
	if len(b.Image) == 0 || len(b.Image) > 64 || b.Image[0] == '.' || strings.Trim(b.Image, "abcdefghijklmnopqrstuvwxyz0123456789._-") != "" || len(b.ManifestDigest) != 71 || !strings.HasPrefix(b.ManifestDigest, "sha256:") || len(b.Cmdline) > 16384 {
		return errors.New("vault backup: invalid recorded boot requirements")
	}
	if strings.Trim(b.ManifestDigest[7:], "0123456789abcdef") != "" {
		return errors.New("vault backup: invalid image digest")
	}
	return nil
}

// ClearState minimizes the lifetime of decrypted TPM state in callers.
func ClearState(files []StateFile) { clearState(files) }
func clearState(files []StateFile) {
	for _, f := range files {
		clear(f.Data)
	}
}

// Decode rejects duplicate keys, excessive nesting, unknown fields and trailing
// JSON. Metadata is bounded by callers before reaching this parser.
func Decode(data []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(data))
	if err := value(d, 0); err != nil {
		return fmt.Errorf("vault backup metadata: %w", err)
	}
	if _, err := d.Token(); err != io.EOF {
		return errors.New("vault backup metadata: trailing JSON")
	}
	if err := strictjson.Stored(data, v); err != nil {
		if strictjson.IsNewer(err) {
			return err
		}
		return errors.New("vault backup metadata: invalid fields or values")
	}
	return nil
}

// DecodeVersion is Decode for metadata with a format version. One later than
// known is from a newer version of Scuro, whatever else Decode would refuse.
func DecodeVersion(data []byte, v any, known int) error {
	if err := strictjson.Version(strictjson.VersionIn(data, "version"), known); err != nil {
		return err
	}
	return Decode(data, v)
}

func value(d *json.Decoder, depth int) error {
	if depth > 16 {
		return errors.New("nesting too deep")
	}
	t, err := d.Token()
	if err != nil {
		return err
	}
	delim, ok := t.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := map[string]bool{}
		for d.More() {
			k, err := d.Token()
			if err != nil {
				return err
			}
			key, ok := k.(string)
			key = strings.ToLower(key)
			// A letter outside ASCII can count as an ASCII one when the field is
			// matched, and then it hides a duplicate from this check.
			if !ok || seen[key] || strings.ContainsFunc(key, func(r rune) bool { return r > 0x7e }) {
				return errors.New("duplicate JSON key")
			}
			seen[key] = true
			if err := value(d, depth+1); err != nil {
				return err
			}
		}
	case '[':
		for d.More() {
			if err := value(d, depth+1); err != nil {
				return err
			}
		}
	default:
		return errors.New("unexpected JSON delimiter")
	}
	_, err = d.Token()
	return err
}
