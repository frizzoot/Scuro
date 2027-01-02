// Package kernelstore verifies and keeps the guest kernels that root selected.
// Kernel release trust is independent of image signing and kernel.org source keys.
package kernelstore

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"

	"scuro/internal/imagesig"
	"scuro/internal/strictjson"
	"scuro/internal/translation"
)

const DefaultDir = "/var/lib/scuro/kernels"
const DefaultKeys = "/etc/scuro/kernel-keys"
const MaxRelease = 1<<53 - 1
const maxKernel = 512 << 20

var sizes = map[string]int64{"vmlinuz": maxKernel, "config": 2 << 20, "manifest.json": 16384, "manifest.sig": imagesig.MaxSignatureFile, "module-signing.x509": 65536}
var hexRE = regexp.MustCompile(`^[0-9a-f]{64}$`)
var versionRE = regexp.MustCompile(`^[0-9]+\.[0-9]+(\.[0-9]+)?-scuro-(cpu|gpu)$`)

type Manifest struct {
	Schema           int    `json:"schema_version"`
	Kind             string `json:"kind"`
	Version          string `json:"version"`
	Architecture     string `json:"architecture"`
	Release          uint64 `json:"release"`
	KernelSHA256     string `json:"kernel_sha256"`
	ConfigSHA256     string `json:"config_sha256"`
	ModuleCertSHA256 string `json:"module_cert_sha256,omitempty"`
}

type Info struct {
	Manifest
	Digest string `json:"manifest_sha256"`
	KeyID  string `json:"key_id"`
	Path   string `json:"path"`
	// EROFSZip comes from the configuration covered by ConfigSHA256.
	EROFSZip []string `json:"erofs_zip,omitempty"`
	// Programs are the other processors whose programs the kernel can give to a
	// translator, from the same configuration.
	Programs []string `json:"programs,omitempty"`
}

// Runs reports whether the kernel can run programs for another processor, named as
// in an image. "" means programs for the kernel's own.
func (i *Info) Runs(programs string) bool {
	return programs == "" || slices.Contains(i.Programs, programs)
}

type File struct {
	Version      string
	Architecture string
	SHA256       string
	Built        int64
}

// Inspect derives the version and digest from one bounded, regular open inode.
// It makes no signature or publisher-trust assertion.
func Inspect(path string) (*File, error) {
	f, err := regular(path, maxKernel)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	v, arch, err := identify(f, false)
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, maxKernel+1))
	if err != nil {
		return nil, err
	}
	if n > maxKernel {
		return nil, errors.New("kernel: the kernel file is too large")
	}
	return &File{Version: v, Architecture: arch, SHA256: hex.EncodeToString(h.Sum(nil)), Built: st.ModTime().Unix()}, nil
}

func Kind(kind string) bool  { return kind == "cpu" || kind == "gpu" }
func sum(data []byte) string { h := sha256.Sum256(data); return hex.EncodeToString(h[:]) }

func (m Manifest) validate(kind string) error {
	if m.Schema != 1 || !Kind(kind) || m.Kind != kind || !knownArchitecture(m.Architecture, kind) || m.Release == 0 || m.Release > MaxRelease || !hexRE.MatchString(m.KernelSHA256) || !hexRE.MatchString(m.ConfigSHA256) || !versionRE.MatchString(m.Version) || !strings.HasSuffix(m.Version, "-scuro-"+kind) || len(m.Version) > 80 {
		return errors.New("kernel: invalid release manifest")
	}
	if kind == "gpu" && !hexRE.MatchString(m.ModuleCertSHA256) || kind == "cpu" && m.ModuleCertSHA256 != "" {
		return errors.New("kernel: invalid module certificate identity")
	}
	return nil
}

func regular(path string, limit int64) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() > limit {
		f.Close()
		return nil, errors.New("kernel: a file is too large or is not a regular file")
	}
	return f, nil
}

func readFile(path string, limit int64) ([]byte, error) {
	f, err := regular(path, limit)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if int64(len(data)) > limit {
		return nil, errors.New("kernel: a file is too large")
	}
	return data, err
}

func hashFile(path string, limit int64) (string, error) {
	f, err := regular(path, limit)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, limit+1))
	if err != nil {
		return "", err
	}
	if n > limit {
		return "", errors.New("kernel: a file is too large")
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func configOptions(data []byte) (map[string]string, error) {
	options := map[string]string{}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "CONFIG_") {
			name, value, ok := strings.Cut(line, "=")
			if !ok {
				return nil, errors.New("kernel: malformed configuration")
			}
			if _, exists := options[name]; exists {
				return nil, errors.New("kernel: duplicate configuration option")
			}
			options[name] = value
		}
	}
	return options, nil
}

// erofsZip reports built-in decompressors only. Linux selects LZ4 when
// EROFS compression is enabled. LZ4HC uses the same on-disk format as LZ4.
func erofsZip(data []byte) []string {
	opts, err := configOptions(data)
	if err != nil || opts["CONFIG_EROFS_FS"] != "y" || opts["CONFIG_EROFS_FS_ZIP"] != "y" {
		return nil
	}
	var codecs []string
	if opts["CONFIG_LZ4_DECOMPRESS"] == "y" {
		codecs = append(codecs, "lz4")
	}
	if opts["CONFIG_EROFS_FS_ZIP_ZSTD"] == "y" && opts["CONFIG_ZSTD_DECOMPRESS"] == "y" {
		codecs = append(codecs, "zstd")
	}
	return codecs
}

// programs are the processors whose programs this kernel can give to a translator.
func programs(arch string, config []byte) []string {
	opts, err := configOptions(config)
	if err != nil || opts["CONFIG_BINFMT_MISC"] != "y" || !translation.Supports(arch, translation.Arch) {
		return nil
	}
	return []string{translation.Arch}
}

func checkConfig(kind string, data []byte) error {
	options, err := configOptions(data)
	if err != nil {
		return err
	}
	required := map[string]string{"CONFIG_LOCALVERSION": `"-scuro-` + kind + `"`, "CONFIG_DM_VERITY": "y", "CONFIG_EROFS_FS": "y", "CONFIG_BLK_DEV_DM": "y", "CONFIG_DM_CRYPT": "y"}
	if kind == "cpu" {
		for _, name := range []string{"CONFIG_XFS_FS", "CONFIG_BTRFS_FS", "CONFIG_PARTITION_ADVANCED", "CONFIG_MSDOS_PARTITION", "CONFIG_EFI_PARTITION"} {
			required[name] = "y"
		}
		// Linux writes disabled values as comments rather than CONFIG_FOO=n.
		if options["CONFIG_MODULES"] != "" && options["CONFIG_MODULES"] != "n" {
			return errors.New("kernel: CPU kernel must not load modules")
		}
		if !bytes.Contains(data, []byte("# CONFIG_MODULES is not set")) && options["CONFIG_MODULES"] != "n" {
			return errors.New("kernel: CPU module policy missing")
		}
	} else {
		required["CONFIG_MODULES"] = "y"
		required["CONFIG_MODULE_SIG"] = "y"
		required["CONFIG_MODULE_SIG_FORCE"] = "y"
	}
	for name, want := range required {
		if options[name] != want {
			return fmt.Errorf("kernel: configuration requires %s=%s", name, want)
		}
	}
	return nil
}

// Verify authenticates a complete bundle directory with explicitly supplied keys.
// Ownership is checked separately by the store for installed generations.
func Verify(dir, kind string, keys []imagesig.PublicKey) (*Info, error) {
	return verifyBundle(dir, kind, keys, nil)
}

// VerifySignature validates a replacement signature and all bundle artifacts
// before the caller publishes the new signature in the reviewed directory.
func VerifySignature(dir, kind string, key imagesig.PublicKey, signature []byte) (*Info, error) {
	if len(signature) == 0 {
		return nil, errors.New("kernel: replacement signature is missing")
	}
	return verifyBundle(dir, kind, []imagesig.PublicKey{key}, signature)
}

func verifyBundle(dir, kind string, keys []imagesig.PublicKey, sig []byte) (*Info, error) {
	if !Kind(kind) {
		return nil, errors.New("kernel: expected cpu or gpu")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	wantCount := 4
	if kind == "gpu" {
		wantCount = 5
	}
	if len(entries) != wantCount {
		return nil, errors.New("kernel: unexpected bundle artifacts")
	}
	data, err := readFile(filepath.Join(dir, "manifest.json"), sizes["manifest.json"])
	if err != nil {
		return nil, err
	}
	if sig == nil {
		sig, err = readFile(filepath.Join(dir, "manifest.sig"), sizes["manifest.sig"])
		if err != nil {
			return nil, err
		}
	}
	id, err := imagesig.VerifyKernel(keys, kind, data, sig)
	if err != nil {
		return nil, fmt.Errorf("kernel signature: %w", err)
	}
	var m Manifest
	if err := strictjson.StoredVersion(data, &m, "schema_version", 1); err != nil {
		return nil, err
	}
	if err := m.validate(kind); err != nil {
		return nil, err
	}
	f, err := regular(filepath.Join(dir, "vmlinuz"), maxKernel)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return nil, err
	}
	if hex.EncodeToString(h.Sum(nil)) != m.KernelSHA256 {
		return nil, errors.New("kernel: vmlinuz differs from signed release")
	}
	config, err := readFile(filepath.Join(dir, "config"), sizes["config"])
	if err != nil {
		return nil, err
	}
	if sum(config) != m.ConfigSHA256 {
		return nil, errors.New("kernel: config differs from signed release")
	}
	if err := checkConfig(kind, config); err != nil {
		return nil, err
	}
	version, arch, err := identify(f, false)
	if err != nil {
		return nil, err
	}
	if version != m.Version {
		return nil, errors.New("kernel: boot version differs from signed release")
	}
	if arch != m.Architecture {
		return nil, errors.New("kernel: architecture differs from signed release")
	}
	if err := checkConfigVersion(config, version, arch); err != nil {
		return nil, err
	}
	if kind == "gpu" {
		cert, err := readFile(filepath.Join(dir, "module-signing.x509"), sizes["module-signing.x509"])
		if err != nil {
			return nil, err
		}
		if _, err := x509.ParseCertificate(cert); err != nil {
			return nil, errors.New("kernel: module certificate must contain only a DER public certificate")
		}
		if sum(cert) != m.ModuleCertSHA256 {
			return nil, errors.New("kernel: module signing certificate differs")
		}
	}
	return &Info{Manifest: m, Digest: sum(data), KeyID: id, Path: filepath.Join(dir, "vmlinuz"), EROFSZip: erofsZip(config), Programs: programs(m.Architecture, config)}, nil
}

// Unpack extracts only bounded, flat regular payloads to a newly owned private
// staging directory. It never follows links or executes bundle contents.
func Unpack(input io.Reader, dir string) error {
	limited := &io.LimitedReader{R: input, N: maxKernel + (4 << 20)}
	tr := tar.NewReader(limited)
	seen := map[string]bool{}
	for {
		header, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		limit, ok := sizes[header.Name]
		if !ok || seen[header.Name] || header.Typeflag != tar.TypeReg || header.Size <= 0 || header.Size > limit {
			return errors.New("kernel: invalid bundle entry")
		}
		seen[header.Name] = true
		file, err := os.OpenFile(filepath.Join(dir, header.Name), os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0600)
		if err != nil {
			return err
		}
		_, copyErr := io.Copy(file, tr)
		modeErr := file.Chmod(0644)
		syncErr := file.Sync()
		closeErr := file.Close()
		if err := errors.Join(copyErr, modeErr, syncErr, closeErr); err != nil {
			return err
		}
	}
	if limited.N == 0 {
		return errors.New("kernel: bundle exceeds size limit")
	}
	for _, name := range []string{"manifest.json", "manifest.sig", "vmlinuz", "config"} {
		if !seen[name] {
			return fmt.Errorf("kernel: bundle lacks %s", name)
		}
	}
	// No concatenated second archive or unbounded trailing stream.
	tail, err := io.ReadAll(io.LimitReader(limited, 65537))
	if err != nil {
		return err
	}
	if len(tail) > 65536 || len(bytes.Trim(tail, "\x00")) != 0 {
		return errors.New("kernel: unexpected data after the end of the bundle")
	}
	return nil
}

// maxMemKernel caps in-memory kernel verification during read-only bundle
// inspection; larger valid kernels spill to an unlinked temp file without fsync.
const maxMemKernel = 64 << 20

// verifyStream validates a signed kernel tar bundle directly from input without
// writing or fsyncing staging files on disk for normal kernel sizes.
func verifyStream(input io.Reader, kind string, keys []imagesig.PublicKey) (*Info, error) {
	if !Kind(kind) {
		return nil, errors.New("kernel: expected cpu or gpu")
	}
	limited := &io.LimitedReader{R: input, N: maxKernel + (4 << 20)}
	tr := tar.NewReader(limited)
	seen := map[string]bool{}
	small := map[string][]byte{}
	var (
		kernelReader io.ReaderAt
		kernelHash   string
		spill        *os.File
	)
	defer func() {
		if spill != nil {
			spill.Close()
		}
	}()
	for {
		header, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		limit, ok := sizes[header.Name]
		if !ok || seen[header.Name] || header.Typeflag != tar.TypeReg || header.Size <= 0 || header.Size > limit {
			return nil, errors.New("kernel: invalid bundle entry")
		}
		seen[header.Name] = true
		if header.Name == "vmlinuz" {
			if header.Size <= maxMemKernel {
				buf := make([]byte, header.Size)
				if _, err := io.ReadFull(tr, buf); err != nil {
					return nil, err
				}
				kernelHash = sum(buf)
				kernelReader = bytes.NewReader(buf)
			} else {
				f, err := os.CreateTemp("", "scuro-kernel-check.")
				if err != nil {
					return nil, err
				}
				_ = os.Remove(f.Name())
				spill = f
				h := sha256.New()
				if _, err := io.Copy(io.MultiWriter(f, h), tr); err != nil {
					return nil, err
				}
				kernelHash = hex.EncodeToString(h.Sum(nil))
				kernelReader = f
			}
			continue
		}
		b, err := io.ReadAll(io.LimitReader(tr, limit+1))
		if err != nil {
			return nil, err
		}
		if int64(len(b)) > limit {
			return nil, errors.New("kernel: invalid bundle entry")
		}
		small[header.Name] = b
	}
	if limited.N == 0 {
		return nil, errors.New("kernel: bundle exceeds size limit")
	}
	for _, name := range []string{"manifest.json", "manifest.sig", "vmlinuz", "config"} {
		if !seen[name] {
			return nil, fmt.Errorf("kernel: bundle lacks %s", name)
		}
	}
	tail, err := io.ReadAll(io.LimitReader(limited, 65537))
	if err != nil {
		return nil, err
	}
	if len(tail) > 65536 || len(bytes.Trim(tail, "\x00")) != 0 {
		return nil, errors.New("kernel: unexpected data after the end of the bundle")
	}
	wantCount := 4
	if kind == "gpu" {
		wantCount = 5
	}
	if len(seen) != wantCount {
		return nil, errors.New("kernel: unexpected bundle artifacts")
	}
	data, sig := small["manifest.json"], small["manifest.sig"]
	id, err := imagesig.VerifyKernel(keys, kind, data, sig)
	if err != nil {
		return nil, fmt.Errorf("kernel signature: %w", err)
	}
	var m Manifest
	if err := strictjson.StoredVersion(data, &m, "schema_version", 1); err != nil {
		return nil, err
	}
	if err := m.validate(kind); err != nil {
		return nil, err
	}
	if kernelHash != m.KernelSHA256 {
		return nil, errors.New("kernel: vmlinuz differs from signed release")
	}
	config := small["config"]
	if sum(config) != m.ConfigSHA256 {
		return nil, errors.New("kernel: config differs from signed release")
	}
	if err := checkConfig(kind, config); err != nil {
		return nil, err
	}
	version, arch, err := identify(kernelReader, false)
	if err != nil {
		return nil, err
	}
	if version != m.Version {
		return nil, errors.New("kernel: boot version differs from signed release")
	}
	if arch != m.Architecture {
		return nil, errors.New("kernel: architecture differs from signed release")
	}
	if err := checkConfigVersion(config, version, arch); err != nil {
		return nil, err
	}
	if kind == "gpu" {
		cert := small["module-signing.x509"]
		if _, err := x509.ParseCertificate(cert); err != nil {
			return nil, errors.New("kernel: module certificate must contain only a DER public certificate")
		}
		if sum(cert) != m.ModuleCertSHA256 {
			return nil, errors.New("kernel: module signing certificate differs")
		}
	}
	return &Info{Manifest: m, Digest: sum(data), KeyID: id, EROFSZip: erofsZip(config), Programs: programs(m.Architecture, config)}, nil
}

// Pack snapshots a local build before signing. It neither creates a signing key
// nor grants trust in that key, and ships no private module-signing material.
func Pack(out io.Writer, kind, kernel, config, certificate string, release uint64, key *imagesig.PrivateKey) error {
	if !Kind(kind) {
		return errors.New("kernel: expected cpu or gpu")
	}
	if key == nil {
		return errors.New("kernel: missing publisher signing key")
	}
	tmp, err := os.MkdirTemp("", "scuro-kernel-pack.")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	files := map[string]string{"vmlinuz": kernel, "config": config}
	if kind == "gpu" {
		files["module-signing.x509"] = certificate
	} else if certificate != "" {
		return errors.New("kernel: CPU bundles do not use module certificates")
	}
	for name, src := range files {
		in, err := regular(src, sizes[name])
		if err != nil {
			return err
		}
		target, err := os.OpenFile(filepath.Join(tmp, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			in.Close()
			return err
		}
		n, copyErr := io.Copy(target, io.LimitReader(in, sizes[name]+1))
		in.Close()
		closeErr := target.Close()
		if err := errors.Join(copyErr, closeErr); err != nil {
			return err
		}
		if n > sizes[name] {
			return errors.New("kernel: build artifact too large")
		}
	}
	f, err := regular(filepath.Join(tmp, "vmlinuz"), maxKernel)
	if err != nil {
		return err
	}
	v, arch, err := identify(f, true)
	f.Close()
	if err != nil {
		return err
	}
	kh, err := hashFile(filepath.Join(tmp, "vmlinuz"), maxKernel)
	if err != nil {
		return err
	}
	cfg, err := readFile(filepath.Join(tmp, "config"), sizes["config"])
	if err != nil {
		return err
	}
	if err := checkConfig(kind, cfg); err != nil {
		return err
	}
	if err := checkConfigVersion(cfg, v, arch); err != nil {
		return err
	}
	// Not in checkConfig: a host still starts the VMs of its older kernels,
	// which do not have this option.
	if options, err := configOptions(cfg); err != nil || options["CONFIG_CPU_MITIGATIONS"] != "y" {
		return errors.New("kernel: this build has no protections against processor flaws (CONFIG_CPU_MITIGATIONS). Build the kernel again")
	}
	m := Manifest{Schema: 1, Kind: kind, Version: v, Architecture: arch, Release: release, KernelSHA256: kh, ConfigSHA256: sum(cfg)}
	if kind == "gpu" {
		cert, err := readFile(filepath.Join(tmp, "module-signing.x509"), sizes["module-signing.x509"])
		if err != nil {
			return err
		}
		if _, err := x509.ParseCertificate(cert); err != nil {
			return errors.New("kernel: module certificate must contain only a DER public certificate")
		}
		m.ModuleCertSHA256 = sum(cert)
	}
	if err := m.validate(kind); err != nil {
		return err
	}
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if err := os.WriteFile(filepath.Join(tmp, "manifest.json"), data, 0600); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(tmp, "manifest.sig"), imagesig.SignKernel(key, kind, data), 0600); err != nil {
		return err
	}
	order := []string{"manifest.json", "manifest.sig", "vmlinuz", "config"}
	if kind == "gpu" {
		order = append(order, "module-signing.x509")
	}
	tw := tar.NewWriter(out)
	for _, name := range order {
		f, err := regular(filepath.Join(tmp, name), sizes[name])
		if err != nil {
			return err
		}
		st, err := f.Stat()
		if err != nil {
			f.Close()
			return err
		}
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0644, Size: st.Size(), Typeflag: tar.TypeReg}); err != nil {
			f.Close()
			return err
		}
		_, err = io.Copy(tw, f)
		f.Close()
		if err != nil {
			return err
		}
	}
	return tw.Close()
}
