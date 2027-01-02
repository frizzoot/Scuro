// Package imagepublish installs complete signed native-image bundles. Publication
// uses one directory exchange; image readers use the same per-name lock and pin
// their selected inodes before releasing it. Existing flat image layouts work.
package imagepublish

import (
	"archive/tar"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"

	"scuro/internal/atomicdir"
	"scuro/internal/digest"
	"scuro/internal/helperipc"
	"scuro/internal/imagesig"
	"scuro/internal/imagework"
	"scuro/internal/strictjson"
)

// Lock coordinates cooperating publishers, starts, signing and removal. The
// returned descriptor owns the lock; closing it releases it. requireRoot is
// false only for tests. Hidden lock files never become installed images.
func Lock(imagesDir, name string, exclusive, requireRoot bool) (*os.File, error) {
	if !helperipc.ValidImageName(name) {
		return nil, fmt.Errorf("invalid image name %q", name)
	}
	return lockFile(imagesDir, name, 0o644, exclusive, requireRoot)
}

// signersLock is no valid image name. Only root can open it.
const signersLock = ".signers"

// LockSigners keeps the keys that the host trusts and the signatures of its
// images together. Hold it shared from the check of a signature until the signed
// build is published, kept beside the images or removed. The replacement of a
// signing key holds it exclusively: it must give every build of the old key a new
// signature before it ends the trust in that key.
//
// Take it before or after the lock of an image. This is safe because whoever holds
// it exclusively waits for no other lock.
func LockSigners(imagesDir string, exclusive, requireRoot bool) (*os.File, error) {
	return lockFile(imagesDir, signersLock, 0o600, exclusive, requireRoot)
}

func lockFile(imagesDir, name string, perm os.FileMode, exclusive, requireRoot bool) (*os.File, error) {
	if err := os.MkdirAll(imagesDir, 0o755); err != nil {
		return nil, err
	}
	if err := owned(imagesDir, true, requireRoot); err != nil {
		return nil, err
	}
	dir := filepath.Join(imagesDir, ".locks")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	if err := owned(dir, true, requireRoot); err != nil {
		return nil, err
	}
	p := filepath.Join(dir, name)
	f, err := os.OpenFile(p, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, perm)
	if err != nil {
		return nil, err
	}
	if err := owned(p, false, requireRoot); err != nil {
		f.Close()
		return nil, err
	}
	mode := syscall.LOCK_SH
	if exclusive {
		mode = syscall.LOCK_EX
	}
	if err := syscall.Flock(int(f.Fd()), mode); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// ReadLock waits for a publication of the image that is about to finish and keeps
// the next one out until the returned file is closed. Any user may take it. It
// is nil when there is no lock that this user can open: the image was then
// installed without one, and the caller must check what it read.
func ReadLock(imagesDir, name string) (*os.File, error) {
	if !helperipc.ValidImageName(name) {
		return nil, fmt.Errorf("invalid image name %q", name)
	}
	f, err := os.OpenFile(filepath.Join(imagesDir, ".locks", name), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, os.ErrPermission) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_SH); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

func owned(p string, dir, root bool) error {
	fi, err := os.Lstat(p)
	if err != nil {
		return err
	}
	if fi.IsDir() != dir || (!dir && !fi.Mode().IsRegular()) || fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("unsafe image publication path %s", p)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || (root && st.Uid != 0) {
		return fmt.Errorf("unsafe image publication owner %s", p)
	}
	return nil
}

// Publisher owns an install transaction. Validate verifies the signed manifest
// and pinned kernel against the keys that are trusted at the time of each call;
// Minimum and RaiseMinimum provide the host rollback record.
// These callbacks run on private staged files or while the image lock is held.
type Publisher struct {
	ImagesDir, Name string
	RequireRoot     bool
	// CreateOnly refuses an existing destination while holding the image lock.
	// Transfers use it to avoid replacing an installed image.
	CreateOnly bool
	// DeferMinimum leaves the rollback record as it is. The helper raises it
	// before the first VM runs the new build, so until then a vault that is
	// sealed to the previous build still opens.
	DeferMinimum bool
	// BeforeUpdate requires an existing image and retains its reviewed build
	// under the exclusive lock, after validating both releases.
	BeforeUpdate func(stage string) (io.Closer, error)
	// KeepReplaced runs under the exclusive lock before an installed build is
	// replaced without BeforeUpdate, and keeps that build if a vault needs it.
	// Nothing is replaced if it fails.
	KeepReplaced func() error
	Validate     func(parent, name string) (uint64, error)
	Minimum      func() (uint64, error)
	RaiseMinimum func(uint64) error
}

// Publish accepts only the four regular native artifacts. Input is opened by
// the unprivileged builder, never by root using a caller-supplied source path.
// committed is true after the atomic exchange, including a later durability or
// rollback-record failure; callers must report that partial success explicitly.
func (p Publisher) Publish(input io.Reader) (committed bool, err error) {
	if !helperipc.ValidImageName(p.Name) || p.Validate == nil || p.Minimum == nil || p.RaiseMinimum == nil {
		return false, errors.New("incomplete image publisher configuration")
	}
	if err := os.MkdirAll(p.ImagesDir, 0o755); err != nil {
		return false, err
	}
	if err := owned(p.ImagesDir, true, p.RequireRoot); err != nil {
		return false, err
	}
	work, err := imagework.Create(p.ImagesDir, imagework.Record{Version: 1, Kind: imagework.Stage, Image: p.Name, Phase: "copying"}, p.RequireRoot)
	if err != nil {
		return false, err
	}
	stage := work.Path
	defer func() {
		if committed && err != nil {
			work.Close()
			err = fmt.Errorf("%w. The files of this update are in %s", err, stage)
		} else {
			err = errors.Join(err, work.Remove())
		}
	}()
	dir := filepath.Join(stage, p.Name)
	if err := os.Mkdir(dir, 0o755); err != nil {
		return false, err
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		return false, err
	}
	if err := copyBundle(input, dir); err != nil {
		return false, err
	}
	release, err := p.Validate(stage, p.Name)
	if err != nil { // no need to wait for the lock
		return false, fmt.Errorf("staged image: %w", err)
	}
	if err := syncDir(dir); err != nil {
		return false, err
	}
	lock, err := Lock(p.ImagesDir, p.Name, true, p.RequireRoot)
	if err != nil {
		return false, err
	}
	defer lock.Close()
	signers, err := LockSigners(p.ImagesDir, false, p.RequireRoot)
	if err != nil {
		return false, err
	}
	defer signers.Close()
	// The copy can take long. A key that was removed meanwhile counts no more.
	if release, err = p.Validate(stage, p.Name); err != nil {
		return false, fmt.Errorf("staged image: %w", err)
	}
	min, err := p.Minimum()
	if err != nil {
		return false, err
	}
	dest := filepath.Join(p.ImagesDir, p.Name)
	_, statErr := os.Lstat(dest)
	if statErr == nil {
		if p.CreateOnly {
			return false, fmt.Errorf("image %s already exists. Transfer will not replace it", p.Name)
		}
		if err := owned(dest, true, p.RequireRoot); err != nil {
			return false, err
		}
		old, err := p.Validate(p.ImagesDir, p.Name)
		if strictjson.IsNewer(err) {
			return false, fmt.Errorf("the installed image %s cannot be replaced: %w. Update Scuro", p.Name, err)
		}
		if err != nil {
			return false, fmt.Errorf("the installed image %s is damaged (%w). Remove it first: scuro image rm %s", p.Name, err, p.Name)
		}
		min = max(min, old)
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return false, statErr
	}
	if release == 0 || release <= min {
		return false, fmt.Errorf("release %d is not newer than installed/recorded release %d. Rebuild or re-sign", release, min)
	}
	manifestDigest, err := digest.FileHex(filepath.Join(dir, "manifest.json"))
	if err != nil {
		return false, err
	}
	if p.BeforeUpdate != nil {
		if statErr != nil {
			return false, errors.New("the installed image disappeared before update")
		}
		pin, err := p.BeforeUpdate(stage)
		if err != nil {
			return false, err
		}
		defer pin.Close()
	} else if statErr == nil && p.KeepReplaced != nil {
		if err := p.KeepReplaced(); err != nil {
			return false, err
		}
	}
	if err := work.Committing("sha256:" + manifestDigest); err != nil {
		return false, err
	}
	if statErr == nil {
		err = atomicdir.Exchange(dir, dest)
	} else {
		err = os.Rename(dir, dest)
	}
	if err != nil {
		return false, fmt.Errorf("atomic image publication: %w", err)
	}
	committed = true
	if err := errors.Join(syncDir(p.ImagesDir), syncDir(stage)); err != nil {
		return true, err
	}
	if p.DeferMinimum {
		return true, nil
	}
	if err := p.RaiseMinimum(release); err != nil {
		return true, fmt.Errorf("minimum release could not be recorded: %w", err)
	}
	return true, nil
}

func syncDir(p string) error {
	f, err := os.Open(p)
	if err != nil {
		return err
	}
	return errors.Join(f.Sync(), f.Close())
}

// copyBundle writes the four regular native artifacts of a bundle into dir.
// Sizes are bounded and names fixed; nothing else in the stream is accepted.
func copyBundle(input io.Reader, dir string) error {
	limits := map[string]int64{"manifest.json": 64 << 10, "manifest.sig": imagesig.MaxSignatureFile, "vmlinuz": 512 << 20, "root.raw": 64 << 30}
	seen := map[string]bool{}
	tr := tar.NewReader(input)
	buf := make([]byte, 256<<10)
	for {
		h, e := tr.Next()
		if e == io.EOF {
			break
		}
		if e != nil {
			return e
		}
		limit, ok := limits[h.Name]
		if !ok || seen[h.Name] || h.Typeflag != tar.TypeReg || h.Size < 1 || h.Size > limit {
			return fmt.Errorf("invalid native bundle entry %q", h.Name)
		}
		seen[h.Name] = true
		f, e := os.OpenFile(filepath.Join(dir, h.Name), os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
		if e != nil {
			return e
		}
		n, e := io.CopyBuffer(f, io.LimitReader(tr, h.Size), buf)
		if e == nil && n != h.Size {
			e = io.ErrUnexpectedEOF
		}
		if e == nil {
			e = f.Chmod(0o644)
		}
		if e == nil {
			e = f.Sync()
		}
		e = errors.Join(e, f.Close())
		if e != nil {
			return e
		}
	}
	if len(seen) != len(limits) {
		return errors.New("native bundle is missing required artifacts")
	}
	return nil
}

// Keep stores a bundle beside the installed images as a retained build (a
// pin), without installing it: nothing starts from it by name. It is for the
// exact build an encrypted vault is sealed to, brought back from a backup.
// validate verifies the staged files (signature under the host's trust,
// kernel hash) and returns the manifest digest, which must equal digest.
func Keep(imagesDir, name, digest string, requireRoot bool, input io.Reader, validate func(dir string) (string, error)) (path string, err error) {
	if !helperipc.ValidImageName(name) || validate == nil {
		return "", errors.New("incomplete image keep configuration")
	}
	if err := os.MkdirAll(imagesDir, 0o755); err != nil {
		return "", err
	}
	if err := owned(imagesDir, true, requireRoot); err != nil {
		return "", err
	}
	pin, err := imagework.Create(filepath.Join(imagesDir, ".pins"), imagework.Record{
		Version: 1, Kind: imagework.Pin, Image: name, Digest: digest, Group: imagework.KeptGroup, Phase: "pinned",
	}, requireRoot)
	if err != nil {
		return "", err
	}
	defer func() {
		if err != nil {
			pin.Remove()
		} else {
			err = pin.Close()
		}
	}()
	if err := copyBundle(input, pin.Path); err != nil {
		return "", err
	}
	lock, err := Lock(imagesDir, name, false, requireRoot)
	if err != nil {
		return "", err
	}
	defer lock.Close()
	signers, err := LockSigners(imagesDir, false, requireRoot)
	if err != nil {
		return "", err
	}
	defer signers.Close()
	got, err := validate(pin.Path)
	if err != nil {
		return "", fmt.Errorf("bundle: %w", err)
	}
	if got != digest {
		return "", errors.New("the bundle is not the image build that was asked for")
	}
	if err := errors.Join(pin.Sync(), syncDir(filepath.Dir(pin.Path))); err != nil {
		return "", err
	}
	return pin.Path, nil
}
