package helper

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"

	"scuro/internal/digest"
	"scuro/internal/helperipc"
	"scuro/internal/imagepublish"
	"scuro/internal/imagesig"
	"scuro/internal/strictjson"
)

// signImage installs a new signed manifest for the installed image name.
//
// The caller (scuro image sign) signs with a private key the helper never
// sees. The helper accepts the pair only when:
//   - the signature is valid for name under a trusted key;
//   - the new manifest is strict, current-version and has a release number
//     above the installed one and not below the recorded minimum;
//   - it describes the files already installed: same tier, kernel and root
//     names and verity, and the kernel file's SHA-256 matches.
//
// So re-signing can only vouch for what is on disk. It raises the minimum
// release, which is what makes an older copy of the image refused later.
func (s *Server) updateImageSignature(name string, manifest, sig []byte, preserve bool) error {
	if _, err := s.checkNewManifest(name, manifest, sig); err != nil { // no need to wait for the locks
		return imageUnchangedError{err}
	}
	lock, err := imagepublish.Lock(s.cfg.ImagesDir, name, true, s.cfg.requireRoot())
	if err != nil {
		return imageUnchangedError{err}
	}
	defer lock.Close()
	signers, err := imagepublish.LockSigners(s.cfg.ImagesDir, false, s.cfg.requireRoot())
	if err != nil {
		return imageUnchangedError{err}
	}
	defer signers.Close()
	next, err := s.checkNewManifest(name, manifest, sig)
	if err != nil {
		return imageUnchangedError{err}
	}
	dir := filepath.Join(s.cfg.ImagesDir, name)
	if err := s.checkInstalledImage(name, dir, manifest, &next, preserve); err != nil {
		return imageUnchangedError{err}
	}
	if !preserve { // the new manifest makes it another build
		if _, err := KeepForVault(s.cfg.ImagesDir, s.cfg.VaultDir, name, s.cfg.requireRoot()); err != nil {
			return imageUnchangedError{err}
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	// Publication starts here. An error from now on may leave a part of it
	// behind, so none of them is an imageUnchangedError.
	if preserve {
		return replaceFile(filepath.Join(dir, "manifest.sig"), sig)
	}
	if err := replaceFile(filepath.Join(dir, "manifest.json"), manifest); err != nil {
		return err
	}
	if err := replaceFile(filepath.Join(dir, "manifest.sig"), sig); err != nil {
		return err
	}
	if err := RaiseMinRelease(s.cfg.MinReleaseDir, name, next.Release, s.cfg.requireRoot()); err != nil {
		return fmt.Errorf("helper: the image was signed, but its minimum release could not be recorded: %w", err)
	}
	s.log.Info("image signed", "name", name, "release", next.Release)
	return nil
}

// imageUnchangedError is a refusal from before the first write to the image or
// to its minimum release.
type imageUnchangedError struct{ error }

func (e imageUnchangedError) Unwrap() error { return e.error }

// checkNewManifest checks what can be known without the installed image: the
// signature and the form of the new manifest.
func (s *Server) checkNewManifest(name string, manifest, sig []byte) (next Manifest, err error) {
	if !helperipc.ValidImageName(name) {
		return next, fmt.Errorf("helper: %q is not a valid image name", name)
	}
	if len(manifest) == 0 || len(manifest) > 64<<10 || len(sig) == 0 || len(sig) > imagesig.MaxSignatureFile {
		return next, errors.New("helper: the manifest or signature is missing or too large")
	}
	keys, err := LoadTrustedKeys(s.cfg.ImageKeysDir, s.cfg.requireRoot())
	if err != nil {
		return next, err
	}
	if _, err := imagesig.Verify(keys, name, manifest, sig); err != nil {
		return next, fmt.Errorf("helper: image %s: %w (is the signing key installed as trusted? packaging/install.sh does that)", name, err)
	}
	if err := strictjson.StoredVersion(manifest, &next, "version", ManifestVersion); err != nil {
		return next, fmt.Errorf("helper: image %s: new manifest: %w", name, err)
	}
	if next.Version != ManifestVersion || next.Release < 1 || next.Release > MaxRelease {
		return next, fmt.Errorf("helper: image %s: the new manifest must be version %d with a release number", name, ManifestVersion)
	}
	return next, nil
}

// checkInstalledImage checks that the new manifest describes the installed
// files and may replace (or, with preserve, is) the installed manifest. The
// caller holds the image's lock.
func (s *Server) checkInstalledImage(name, dir string, manifest []byte, next *Manifest, preserve bool) error {
	for _, p := range []string{s.cfg.ImagesDir, dir} {
		if err := checkOwned(p, true, s.cfg.requireRoot()); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("helper: there is no image named %s (list them with: scuro image ls)", name)
			}
			return err
		}
	}
	oldData, err := readOwned(filepath.Join(dir, "manifest.json"), 64<<10, s.cfg.requireRoot())
	if err != nil {
		return err
	}
	var old Manifest
	if err := strictjson.StoredVersion(oldData, &old, "version", ManifestVersion); err != nil {
		return fmt.Errorf("helper: image %s: installed manifest: %w", name, err)
	}
	if old.Tier != next.Tier || old.Kernel != next.Kernel || old.Root != next.Root || old.Verity != next.Verity || old.InventorySHA256 != next.InventorySHA256 || old.AgentSHA256 != next.AgentSHA256 || old.Programs != next.Programs || old.Boot != next.Boot || !sameDisk(old.Disk, next.Disk) {
		return fmt.Errorf("helper: image %s: the new manifest does not describe the installed image", name)
	}
	min, err := ReadMinRelease(s.cfg.MinReleaseDir, name, s.cfg.requireRoot())
	if err != nil {
		return err
	}
	if preserve && !bytes.Equal(manifest, oldData) {
		return errors.New("helper: signature refresh needs the exact installed manifest bytes")
	}
	if !preserve && (next.Release <= old.Release || next.Release < min) {
		return fmt.Errorf("helper: image %s: release %d is not newer than the installed release %d (minimum %d)", name, next.Release, old.Release, min)
	}
	if next.Disk != nil {
		// The disk is hashed by `scuro image sign` and again when a VM's
		// disk is made from it; the sizes must agree here.
		if next.Tier != "fullvm" || next.Boot != BootDisk {
			return fmt.Errorf("helper: image %s: bad disk manifest", name)
		}
		if _, err := loadDiskImage(name, dir, next, s.cfg.requireRoot()); err != nil {
			return err
		}
		return nil
	}
	if !helperipc.ValidImageName(next.Kernel) {
		return fmt.Errorf("helper: image %s: bad kernel file name %q", name, next.Kernel)
	}
	kp := filepath.Join(dir, next.Kernel)
	if err := checkOwned(kp, false, s.cfg.requireRoot()); err != nil {
		return err
	}
	sum, err := digest.File(kp)
	if err != nil {
		return err
	}
	if fmt.Sprintf("%x", sum) != next.KernelSHA256 {
		return fmt.Errorf("helper: image %s: the kernel on disk does not match the new manifest", name)
	}
	return nil
}

// replaceFile writes data next to path and renames it into place.
func replaceFile(path string, data []byte) error {
	tmp := path + ".new"
	os.Remove(tmp)
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, 0o644)
	if err != nil {
		return err
	}
	_, werr := f.Write(data)
	serr := f.Sync()
	cerr := f.Close()
	if err := errors.Join(werr, serr, cerr); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

func sameDisk(a, b *DiskManifest) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}
