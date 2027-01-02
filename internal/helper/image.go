package helper

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"

	"scuro/internal/arch"
	"scuro/internal/digest"
	"scuro/internal/helperipc"
	"scuro/internal/imagesig"
	"scuro/internal/policy"
	"scuro/internal/strictjson"
	"scuro/internal/translation"
	"scuro/internal/vm"
)

// ManifestVersion is the manifest version `scuro image sign -dir` writes. It adds
// the release number used for rollback protection (see release.go). The
// helper still accepts version 2 manifests, which have no release number
// and count as release 0: they start only while no newer release of the
// same image has been seen on this host.
const ManifestVersion = 3

// ManifestVersionNoRelease is the older manifest version still accepted.
const ManifestVersionNoRelease = 2

// Manifest describes an installed image: <images>/<name>/manifest.json,
// signed by <images>/<name>/manifest.sig.
//
// An image is trusted when its manifest carries a valid signature from a
// key in the trusted keys directory. The manifest pins the kernel by
// SHA-256 and the root filesystem by its dm-verity root hash, so the
// signature covers everything QEMU is given. Root ownership of the images
// directory is still checked, as a second line.
type Manifest struct {
	Version      int         `json:"version"`
	Release      uint64      `json:"release,omitempty"`
	Tier         policy.Tier `json:"tier"`
	Kernel       string      `json:"kernel"` // file name inside the image dir
	KernelSHA256 string      `json:"kernel_sha256"`
	// InventorySHA256 binds the canonical inventory embedded in the verity root.
	// Absence means unknown package coverage, not an empty package list.
	InventorySHA256 string `json:"inventory_sha256,omitempty"`
	// AgentSHA256 is the identity of the guest agent in the image: the hash of
	// that agent built without a revision (buildinfo.Identity.Agent), not of the
	// file in the image. It tells scuro upgrade whether the agent is current.
	// Nothing is trusted because of it. Absent means unknown.
	AgentSHA256 string `json:"agent_sha256,omitempty"`
	Root        string `json:"root"` // file name inside the image dir
	Verity      struct {
		DataBlocks uint64 `json:"data_blocks"`
		RootHash   string `json:"root_hash"`
		Salt       string `json:"salt"`
	} `json:"verity"`
	// Boot is "" for a Scuro image (kernel + dm-verity root) or BootDisk for
	// an imported OS disk (see disk.go). Disk is set exactly when Boot is.
	Boot string        `json:"boot,omitempty"`
	Disk *DiskManifest `json:"disk,omitempty"`
	// Needs says what the image's workload cannot run without, so a start
	// whose policy lacks it is refused before boot with a clear reason.
	Needs *ImageNeeds `json:"needs,omitempty"`
	// Architecture says which computers run the image: see package arch.
	Architecture string `json:"architecture,omitempty"`
	// Programs is the processor of the image's programs when they need a
	// translator in the VM: see package translation. A Scuro that does not know
	// the field refuses the image.
	Programs string `json:"programs,omitempty"`
}

// ImageNeeds are the resources an image's workload cannot run without.
type ImageNeeds struct {
	Vault   bool `json:"vault,omitempty"`   // its system lives in the vault
	Scratch bool `json:"scratch,omitempty"` // it writes to /scratch
	// Sources are the hosts a system image installs from on its first start
	// and Login that it serves ssh to the host. Neither is enforced at start
	// (an installed machine may drop them); a new VM is offered them.
	Sources []string `json:"sources,omitempty"`
	Login   bool     `json:"login,omitempty"`
}

// Image is a resolved, checked image.
type Image struct {
	Signer  string // verified hybrid publisher key ID
	Tier    policy.Tier
	Release uint64 // 0 for a version 2 manifest, which has none
	// ManifestDigest pins the exact signed manifest bytes of a native image.
	// Imported disk policies instead pin the raw template's Disk.Digest().
	ManifestDigest string
	// KernelSHA256 is the kernel's hash from the signed manifest (hex).
	KernelSHA256    string
	InventorySHA256 string
	AgentSHA256     string // identity of the guest agent, "" when unknown
	Kernel          string
	Root            string
	Verity          vm.Verity
	// Disk is set for an imported OS disk, which has no Kernel, Root or Verity.
	Disk *DiskImage
	// Needs is from the signed manifest (zero: nothing declared).
	Needs ImageNeeds
	// Programs is the processor of the programs, "" when it is that of the VM.
	Programs string
}

// LoadImage resolves an image by name. The name is never used as a path
// fragment until it has passed validImageName, every file it leads to must
// be a regular, root-owned file that only root can write, and the manifest
// must be signed by one of keys.
func LoadImage(imagesDir, name string, requireRoot bool, keys []imagesig.PublicKey) (*Image, error) {
	return loadImageWith(imagesDir, name, requireRoot, keys, digest.File)
}

func loadImageWith(imagesDir, name string, requireRoot bool, keys []imagesig.PublicKey, hashKernel func(string) ([sha256.Size]byte, error)) (*Image, error) {
	if !helperipc.ValidImageName(name) {
		return nil, fmt.Errorf("image: bad name %q", name)
	}
	dir := filepath.Join(imagesDir, name)
	for _, p := range []string{imagesDir, dir} {
		if err := checkOwned(p, true, requireRoot); err != nil {
			if errors.Is(err, os.ErrNotExist) && p == dir {
				return nil, fmt.Errorf("image %s is not installed", name)
			}
			return nil, err
		}
	}
	return loadImageDirWith(dir, name, requireRoot, keys, hashKernel)
}

// loadImageDir checks and loads the image called name from dir, which the
// caller has checked to be a safe directory.
func loadImageDir(dir, name string, requireRoot bool, keys []imagesig.PublicKey) (*Image, error) {
	return loadImageDirWith(dir, name, requireRoot, keys, digest.File)
}

func loadImageDirWith(dir, name string, requireRoot bool, keys []imagesig.PublicKey, hashKernel func(string) ([sha256.Size]byte, error)) (*Image, error) {
	if err := checkOwned(dir, true, requireRoot); err != nil {
		return nil, err
	}
	data, err := readOwned(filepath.Join(dir, "manifest.json"), 64<<10, requireRoot)
	if err != nil {
		return nil, err
	}
	sig, err := readOwned(filepath.Join(dir, "manifest.sig"), imagesig.MaxSignatureFile, requireRoot)
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("image %s is not signed (sign it with: scuro image sign %s)", name, name)
	}
	if err != nil {
		return nil, err
	}
	// Nothing in the manifest is looked at before the signature checks out.
	signer, err := imagesig.Verify(keys, name, data, sig)
	if err != nil {
		return nil, fmt.Errorf("image %s: %w (the installer trusts the installing user's key)", name, err)
	}
	var m Manifest
	if err := strictjson.StoredVersion(data, &m, "version", ManifestVersion); err != nil {
		return nil, fmt.Errorf("image %s: manifest: %w", name, err)
	}
	switch {
	case m.Version == ManifestVersion && m.Release >= 1 && m.Release <= MaxRelease:
	case m.Version == ManifestVersion:
		return nil, fmt.Errorf("image %s: bad release number %d", name, m.Release)
	case m.Version == ManifestVersionNoRelease && m.Release == 0:
	default:
		return nil, fmt.Errorf("image %s: manifest version %d unsupported", name, m.Version)
	}
	if err := arch.Check("the image "+name, m.Architecture); err != nil {
		return nil, err
	}
	switch m.Tier {
	case policy.TierNative, policy.TierOCI, policy.TierFullVM:
	default:
		return nil, fmt.Errorf("image %s: unknown tier %q", name, m.Tier)
	}
	if m.InventorySHA256 != "" {
		if hash, err := hex.DecodeString(m.InventorySHA256); err != nil || len(hash) != sha256.Size || m.Tier != policy.TierNative || m.Boot != "" || m.Disk != nil {
			return nil, fmt.Errorf("image %s: invalid native inventory identity", name)
		}
	}
	if m.AgentSHA256 != "" {
		if hash, err := hex.DecodeString(m.AgentSHA256); err != nil || len(hash) != sha256.Size || m.Boot != "" || m.Disk != nil {
			return nil, fmt.Errorf("image %s: invalid guest agent identity", name)
		}
	}
	if m.Programs != "" && (!translation.Supports(arch.Host(), m.Programs) || m.Tier != policy.TierNative || m.Boot != "" || m.Disk != nil) {
		return nil, fmt.Errorf("image %s: this host cannot run programs for %q", name, m.Programs)
	}
	if m.Boot != "" || m.Disk != nil {
		img, err := loadDiskImage(name, dir, &m, requireRoot)
		if err == nil {
			img.Signer = signer
		}
		return img, err
	}
	want, err := hex.DecodeString(m.KernelSHA256)
	if err != nil || len(want) != sha256.Size {
		return nil, fmt.Errorf("image %s: bad kernel_sha256", name)
	}
	manifestSum := sha256.Sum256(data)
	img := &Image{Signer: signer,
		Tier:            m.Tier,
		Release:         m.Release,
		ManifestDigest:  "sha256:" + hex.EncodeToString(manifestSum[:]),
		KernelSHA256:    hex.EncodeToString(want),
		InventorySHA256: m.InventorySHA256,
		AgentSHA256:     m.AgentSHA256,
		Needs:           needsOf(m.Needs),
		Programs:        m.Programs,
		Verity:          vm.Verity{DataBlocks: m.Verity.DataBlocks, RootHash: m.Verity.RootHash, Salt: m.Verity.Salt},
	}
	for _, x := range []struct {
		file string
		dst  *string
	}{{m.Kernel, &img.Kernel}, {m.Root, &img.Root}} {
		if !helperipc.ValidImageName(x.file) {
			return nil, fmt.Errorf("image %s: bad file name %q", name, x.file)
		}
		p := filepath.Join(dir, x.file)
		if err := checkOwned(p, false, requireRoot); err != nil {
			return nil, err
		}
		*x.dst = p
	}
	// The root filesystem is checked block by block by dm-verity in the
	// guest; the kernel has no such check, so hash it here.
	got, err := hashKernel(img.Kernel)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(got[:], want) {
		return nil, fmt.Errorf("image %s: kernel does not match the signed manifest", name)
	}
	return img, nil
}

func readOwned(p string, limit int64, requireRoot bool) ([]byte, error) {
	// The checks are about the file that is open, not about its name.
	f, err := os.OpenFile(p, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, syscall.ELOOP) {
		return nil, fmt.Errorf("%s: symlinks are not allowed", p)
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if err := checkInfo(p, fi, false, requireRoot); err != nil {
		return nil, err
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%s: larger than %d bytes", p, limit)
	}
	return data, nil
}

// LoadTrustedKeys reads the image signing keys the helper trusts. The
// directory and every key file must pass the same ownership checks as
// images.
func LoadTrustedKeys(dir string, requireRoot bool) ([]imagesig.PublicKey, error) {
	keys, err := ReadImageKeys(dir, requireRoot)
	if err != nil {
		return nil, err
	}
	if len(keys) == 0 {
		return nil, fmt.Errorf("no trusted image keys in %s (packaging/install.sh installs yours)", dir)
	}
	return keys, nil
}

// ReadImageKeys checks the same store as LoadTrustedKeys but allows an
// empty, correctly owned directory when enrolling the first publisher.
func ReadImageKeys(dir string, requireRoot bool) ([]imagesig.PublicKey, error) {
	if err := checkOwned(dir, true, requireRoot); err != nil {
		return nil, fmt.Errorf("trusted image keys: %w", err)
	}
	keys, err := imagesig.LoadDir(dir, func(p string) error { return checkOwned(p, false, requireRoot) })
	if err != nil {
		return nil, fmt.Errorf("trusted image keys: %w", err)
	}
	return keys, nil
}

// checkOwned refuses symlinks, the wrong file type, group/other write
// permission and, when requireRoot, any owner but root.
func checkOwned(p string, dir, requireRoot bool) error {
	fi, err := os.Lstat(p)
	if err != nil {
		return err
	}
	return checkInfo(p, fi, dir, requireRoot)
}

func checkInfo(p string, fi os.FileInfo, dir, requireRoot bool) error {
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%s: symlinks are not allowed", p)
	}
	if dir != fi.IsDir() || (!dir && !fi.Mode().IsRegular()) {
		return fmt.Errorf("%s: wrong file type", p)
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%s: writable by group or others", p)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return errors.New("cannot read file owner")
	}
	if requireRoot && st.Uid != 0 {
		return fmt.Errorf("%s: not owned by root", p)
	}
	return nil
}

func needsOf(n *ImageNeeds) ImageNeeds {
	if n == nil {
		return ImageNeeds{}
	}
	return *n
}

// CheckNeeds refuses a policy that lacks what the image needs.
func CheckNeeds(image string, n ImageNeeds, p *policy.Policy) error {
	switch {
	case n.Vault && p.Resources.VaultMiB == 0:
		return fmt.Errorf("image %s keeps its system in a vault, but the policy of %s gives it none (resources.vault_mib)", image, p.Name)
	case n.Scratch && p.Resources.ScratchMiB == 0:
		return fmt.Errorf("image %s needs a scratch disk, but the policy of %s gives it none (resources.scratch_mib)", image, p.Name)
	}
	return nil
}
