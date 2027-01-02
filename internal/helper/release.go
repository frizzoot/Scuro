package helper

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"syscall"

	"scuro/internal/helperipc"
	"scuro/internal/imagepublish"
	"scuro/internal/policy"
)

// Rollback protection.
//
// Every signed manifest (version 3) carries a release number that goes up
// each time the image is built or re-signed. The host keeps, per image name,
// the newest release it has seen in <MinReleaseDir>/<name>, a root-owned file
// holding one decimal number. An image whose release is below that number is
// an older build being replayed (a validly signed, but outdated, image put
// back in place) and is refused.
//
// The minimum only goes up: `scuro build` raises it when it installs, and the
// helper raises it whenever it starts a newer release. To go back to an older
// build on purpose, re-sign it (scuro image sign NAME), which gives it
// a new, higher release.

// MaxRelease bounds release numbers so they survive JSON round trips as
// exact integers.
const MaxRelease = 1<<53 - 1

// ReadMinRelease returns the minimum release recorded for an image, or 0 when
// none has been recorded yet. The directory and file must pass the same
// ownership checks as images.
func ReadMinRelease(dir, name string, requireRoot bool) (uint64, error) {
	if !helperipc.ValidImageName(name) {
		return 0, fmt.Errorf("image: bad name %q", name)
	}
	if err := checkOwned(dir, true, requireRoot); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, nil
		}
		return 0, fmt.Errorf("minimum release: %w", err)
	}
	data, err := readOwned(filepath.Join(dir, name), 64, requireRoot)
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("minimum release: %w", err)
	}
	n, err := strconv.ParseUint(string(bytes.TrimSpace(data)), 10, 64)
	if err != nil || n > MaxRelease {
		return 0, fmt.Errorf("minimum release for %s: bad number in %s", name, filepath.Join(dir, name))
	}
	return n, nil
}

// RaiseMinRelease records release as the minimum for name if it is higher
// than what is recorded. It never lowers the minimum.
func RaiseMinRelease(dir, name string, release uint64, requireRoot bool) error {
	lock, err := imagepublish.Lock(dir, name, true, requireRoot)
	if err != nil {
		return err
	}
	defer lock.Close()
	cur, err := ReadMinRelease(dir, name, requireRoot)
	if err != nil {
		return err
	}
	if release <= cur {
		return nil
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	if err := checkOwned(dir, true, requireRoot); err != nil {
		return err
	}
	tmp := filepath.Join(dir, "."+name+".new")
	os.Remove(tmp)
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, 0o644)
	if err != nil {
		return err
	}
	// Not secret, and the signer (an ordinary user) reads it to pick the
	// next release: readable whatever umask the caller inherited.
	merr := f.Chmod(0o644)
	_, werr := fmt.Fprintf(f, "%d\n", release)
	serr := errors.Join(merr, f.Sync())
	cerr := f.Close()
	if err := errors.Join(werr, serr, cerr); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, filepath.Join(dir, name)); err != nil {
		os.Remove(tmp)
		return err
	}
	// Persist the renamed directory entry as well as the file contents.
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	return errors.Join(d.Sync(), d.Close())
}

// RollbackCheck decides whether an image may start given its release and
// the recorded minimum.
//
// mode is the policy's image.rollback_protection: "" (default: on unless the
// host opted out), policy.RollbackRequired (on, even if the host opted out,
// and the image must carry a release number) or policy.RollbackOff (this
// workload opts out; insecure). hostOff is the helper's
// -insecure-allow-image-rollback switch.
func RollbackCheck(name string, release, min uint64, mode string, hostOff bool) error {
	if mode == policy.RollbackRequired && release == 0 {
		return fmt.Errorf("image %s has no release number, and the policy requires rollback protection (re-sign it: scuro image sign %s)", name, name)
	}
	if mode == policy.RollbackOff || (hostOff && mode != policy.RollbackRequired) {
		return nil
	}
	if release < min {
		return fmt.Errorf("image %s is release %d, older than release %d already used on this host. Scuro refuses a rollback to an older build. Build the image again with scuro build, or sign this build again if you want to use it: scuro image sign %s", name, release, min, name)
	}
	return nil
}

// releaseRecordError decides what failing to record an image's release means.
// With the default protection it is only a warning (nil): the image itself is
// fine, and only later checks are weaker. A policy that requires rollback
// protection cannot be honoured without the record, so it fails closed.
func releaseRecordError(name, mode string, err error) error {
	if mode != policy.RollbackRequired {
		return nil
	}
	return fmt.Errorf("image %s: the policy requires rollback protection, but this host cannot record the image's release: %w", name, err)
}
