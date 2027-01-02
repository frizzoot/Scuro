package helper

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"

	"scuro/internal/helperipc"
	"scuro/internal/imagepublish"
	"scuro/internal/imagesig"
	"scuro/internal/kernelstore"
)

type verifiedKernel struct {
	id      diskFileID
	sum     [sha256.Size]byte
	version string
}

// kernelFact returns the SHA-256 digest and version string of a kernel file,
// caching positive results keyed on the file's (dev, ino, size, mtime, ctime)
// identity in helper memory (matching verifyDisk).
func (s *Server) kernelFact(path string) ([sha256.Size]byte, string, error) {
	st, err := os.Stat(path)
	if err != nil {
		return [sha256.Size]byte{}, "", err
	}
	id, ok := fileID(st)
	if ok {
		s.kernelOKMu.Lock()
		known, hit := s.kernelOK[path]
		s.kernelOKMu.Unlock()
		if hit && known.id == id {
			return known.sum, known.version, nil
		}
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return [sha256.Size]byte{}, "", err
	}
	defer f.Close()
	if fst, err := f.Stat(); err == nil {
		id, ok = fileID(fst)
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return [sha256.Size]byte{}, "", err
	}
	var sum [sha256.Size]byte
	h.Sum(sum[:0])
	version := ""
	if _, err := f.Seek(0, io.SeekStart); err == nil {
		if v, err := kernelstore.Version(f); err == nil {
			version = v
		}
	}
	if ok {
		s.kernelOKMu.Lock()
		if s.kernelOK == nil {
			s.kernelOK = map[string]verifiedKernel{}
		}
		s.kernelOK[path] = verifiedKernel{id: id, sum: sum, version: version}
		s.kernelOKMu.Unlock()
	}
	return sum, version, nil
}

func (s *Server) kernelHash(path string) ([sha256.Size]byte, error) {
	sum, _, err := s.kernelFact(path)
	return sum, err
}

func (s *Server) kernelVersion(path string) string {
	if path == "" {
		return ""
	}
	_, v, err := s.kernelFact(path)
	if err != nil {
		return ""
	}
	return v
}

func (s *Server) loadImage(name string, keys []imagesig.PublicKey) (*Image, error) {
	return loadImageWith(s.cfg.ImagesDir, name, s.cfg.requireRoot(), keys, s.kernelHash)
}

// images checks every installed image the way a start would, so the list
// shows what would really boot. A bad image is reported, not hidden.
func (s *Server) images() []helperipc.ImageInfo {
	var out []helperipc.ImageInfo
	ents, err := os.ReadDir(s.cfg.ImagesDir)
	if err != nil {
		return out
	}
	signers, err := imagepublish.LockSigners(s.cfg.ImagesDir, false, s.cfg.requireRoot())
	if err == nil {
		defer signers.Close()
	}
	keys, keyErr := LoadTrustedKeys(s.cfg.ImageKeysDir, s.cfg.requireRoot())
	for _, e := range ents {
		if !e.IsDir() || !helperipc.ValidImageName(e.Name()) {
			continue
		}
		info := helperipc.ImageInfo{Name: e.Name()}
		dir := filepath.Join(s.cfg.ImagesDir, e.Name())
		lock, lockErr := imagepublish.Lock(s.cfg.ImagesDir, e.Name(), false, s.cfg.requireRoot())
		if lockErr != nil {
			info.Error = lockErr.Error()
			out = append(out, info)
			continue
		}
		info.StoredBytes = storedBytes(dir)
		if keyErr != nil {
			info.Manifest, _ = manifestDigest(dir, s.cfg.requireRoot())
			info.Error = keyErr.Error()
		} else if img, err := s.loadImage(e.Name(), keys); err != nil {
			info.Manifest, _ = manifestDigest(dir, s.cfg.requireRoot())
			info.Error = err.Error()
		} else {
			if img.ManifestDigest != "" {
				info.Manifest = img.ManifestDigest
			} else {
				info.Manifest, _ = manifestDigest(dir, s.cfg.requireRoot())
			}
			info.Tier = string(img.Tier)
			if img.Disk != nil {
				info.Boot, info.Bytes = BootDisk, uint64(img.Disk.Size)
			}
			info.Release, info.Publisher = img.Release, img.Signer
			info.Kernel, info.KernelSHA256, info.AgentSHA256 = s.kernelVersion(img.Kernel), img.KernelSHA256, img.AgentSHA256
			info.Programs = img.Programs
			info.NeedsVault, info.NeedsScratch = img.Needs.Vault, img.Needs.Scratch
			info.NeedsSources, info.NeedsLogin = img.Needs.Sources, img.Needs.Login
			min, err := ReadMinRelease(s.cfg.MinReleaseDir, e.Name(), s.cfg.requireRoot())
			info.MinRelease = min
			if err == nil {
				err = RollbackCheck(e.Name(), img.Release, min, "", s.cfg.AllowImageRollback)
			}
			if err != nil {
				info.Error = err.Error()
			}
		}
		lock.Close()
		out = append(out, info)
	}
	return out
}

// storedBytes is the space that the files in dir use, as du counts it. A part
// that cannot be read is left out: this number is only shown.
func storedBytes(dir string) uint64 {
	var n uint64
	filepath.WalkDir(dir, func(_ string, d os.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return nil
		}
		if fi, err := d.Info(); err == nil {
			if st, ok := fi.Sys().(*syscall.Stat_t); ok {
				n += uint64(st.Blocks) * 512
			}
		}
		return nil
	})
	return n
}

// manifestDigest is the digest of the manifest installed in dir. It does not
// check the signature: it only tells one installed build from another.
func manifestDigest(dir string, requireRoot bool) (string, error) {
	data, err := readOwned(filepath.Join(dir, "manifest.json"), 64<<10, requireRoot)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

// removeImage deletes the installed image name. It keeps the image's minimum
// release on file, so an older copy put back later is still refused as a
// rollback. With expected, it deletes only the build with that manifest digest.
// It reports whether a private copy of the build stays for an encrypted vault.
func (s *Server) removeImage(name, expected string) (kept bool, err error) {
	if !helperipc.ValidImageName(name) {
		return false, fmt.Errorf("helper: %q is not a valid image name", name)
	}
	// A start holds this lock until its VM is in s.vms.
	lock, err := imagepublish.Lock(s.cfg.ImagesDir, name, true, s.cfg.requireRoot())
	if err != nil {
		return false, err
	}
	defer lock.Close()
	signers, err := imagepublish.LockSigners(s.cfg.ImagesDir, false, s.cfg.requireRoot())
	if err != nil {
		return false, err
	}
	defer signers.Close()
	if vm := s.vmOfImage(name); vm != "" {
		return false, fmt.Errorf("helper: the image %s is used by the running VM %s. Stop it first", name, vm)
	}
	dir := filepath.Join(s.cfg.ImagesDir, name)
	fi, err := os.Lstat(dir)
	if errors.Is(err, os.ErrNotExist) {
		return false, fmt.Errorf("helper: there is no image named %s (list them with: scuro image ls)", name)
	}
	if err != nil {
		return false, err
	}
	// Only a real directory directly under the images directory is removed,
	// never a link that points somewhere else.
	if !fi.IsDir() {
		return false, fmt.Errorf("helper: %s is not an image directory", dir)
	}
	if expected != "" {
		if got, err := manifestDigest(dir, s.cfg.requireRoot()); err != nil {
			return false, fmt.Errorf("helper: cannot read the manifest of the image %s. Nothing was removed: %w", name, err)
		} else if got != expected {
			return false, fmt.Errorf("helper: the image %s is not the build selected for removal. Nothing was removed", name)
		}
	}
	if kept, err = KeepForVault(s.cfg.ImagesDir, s.cfg.VaultDir, name, s.cfg.requireRoot()); err != nil {
		return false, err
	}
	if err := os.RemoveAll(dir); err != nil {
		return kept, err
	}
	s.log.Info("image removed", "name", name, "kept_for_vault", kept)
	return kept, nil
}

// vmOfImage is a running VM that was started from the image name, or "".
func (s *Server) vmOfImage(name string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	for vm, r := range s.vms {
		if r != nil && r.info.Image == name {
			return vm
		}
	}
	return ""
}

// verifyPublisher returns only the key that authenticated this exact image.
// Keep the lock across signature, kernel and rollback checks.
func (s *Server) verifyPublisher(name string) (*helperipc.VerifiedImage, error) {
	lock, err := imagepublish.Lock(s.cfg.ImagesDir, name, false, s.cfg.requireRoot())
	if err != nil {
		return nil, err
	}
	defer lock.Close()
	signers, err := imagepublish.LockSigners(s.cfg.ImagesDir, false, s.cfg.requireRoot())
	if err != nil {
		return nil, err
	}
	defer signers.Close()
	keys, err := LoadTrustedKeys(s.cfg.ImageKeysDir, s.cfg.requireRoot())
	if err != nil {
		return nil, err
	}
	img, err := s.loadImage(name, keys)
	if err != nil {
		return nil, err
	}
	floor, err := ReadMinRelease(s.cfg.MinReleaseDir, name, s.cfg.requireRoot())
	if err != nil {
		return nil, err
	}
	if err := RollbackCheck(name, img.Release, floor, "", false); err != nil {
		return nil, err
	}
	for _, k := range keys {
		if !k.VolumeOnly && k.ID == img.Signer && k.Allows(name) {
			return &helperipc.VerifiedImage{Name: name, Release: img.Release, Signer: img.Signer, Manifest: img.ManifestDigest, PublicKey: string(imagesig.MarshalPublic(k)) + "scope " + name + "\n"}, nil
		}
	}
	return nil, errors.New("the key that verified this image is no longer installed")
}
