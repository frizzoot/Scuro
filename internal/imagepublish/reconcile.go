package imagepublish

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"scuro/internal/helperipc"
	"scuro/internal/imagework"
)

// Reconcile checks a leased committing stage against the installed signed
// generation. It never moves or deletes either bundle. Validate must recheck
// current trust; RaiseMinimum must make the release record durable, including
// an already-matching record left by an interrupted directory fsync.
func (p Publisher) Reconcile(stage, intended string) (string, error) {
	if !helperipc.ValidImageName(p.Name) || p.Validate == nil || p.Minimum == nil || p.RaiseMinimum == nil ||
		len(intended) != 71 || !strings.HasPrefix(intended, "sha256:") || strings.IndexFunc(intended[7:], func(c rune) bool { return !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') }) != -1 ||
		filepath.Dir(stage) != filepath.Clean(p.ImagesDir) || !strings.HasPrefix(filepath.Base(stage), imagework.Stage) {
		return "", errors.New("invalid request to finish an image update")
	}
	lock, err := Lock(p.ImagesDir, p.Name, true, p.RequireRoot)
	if err != nil {
		return "", err
	}
	defer lock.Close()
	if err := owned(stage, true, p.RequireRoot); err != nil {
		return "", err
	}
	// A present bundle must pass current trust, ownership and kernel checks
	// before its digest or release can authorize any result.
	read := func(parent string) (string, uint64, error) {
		if _, err := os.Lstat(filepath.Join(parent, p.Name)); errors.Is(err, os.ErrNotExist) {
			return "", 0, nil
		} else if err != nil {
			return "", 0, err
		}
		release, err := p.Validate(parent, p.Name)
		if err != nil {
			return "", 0, err
		}
		if release == 0 {
			return "", 0, errors.New("only native images with a release number can be finished this way")
		}
		path := filepath.Join(parent, p.Name, "manifest.json")
		if err := owned(path, false, p.RequireRoot); err != nil {
			return "", 0, err
		}
		f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if err != nil {
			return "", 0, err
		}
		data, err := io.ReadAll(io.LimitReader(f, (64<<10)+1))
		f.Close()
		if err != nil || len(data) > 64<<10 {
			return "", 0, errors.New("the manifest of the image is too large or cannot be read")
		}
		return fmt.Sprintf("sha256:%x", sha256.Sum256(data)), release, nil
	}
	staged, stagedRelease, err := read(stage)
	if err != nil {
		return "", fmt.Errorf("new image: %w", err)
	}
	installed, installedRelease, err := read(p.ImagesDir)
	if err != nil {
		return "", fmt.Errorf("installed image: %w", err)
	}
	minimum, err := p.Minimum()
	if err != nil {
		return "", err
	}
	if installed != "" && installedRelease < minimum {
		return "", errors.New("the installed image is older than the minimum release. No files were removed")
	}
	if staged == intended && stagedRelease > max(installedRelease, minimum) {
		return "The update did not replace the installed image. The new image is kept, and the minimum release did not change", nil
	}
	if installed != intended || (staged != "" && stagedRelease >= installedRelease) {
		return "", errors.New("cannot find out which of the two images the update installed. No files were removed")
	}
	// Repeat the post-rename durability boundary before raising the floor.
	// A later failure leaves the stage untouched, so retry remains safe.
	if err := errors.Join(syncDir(p.ImagesDir), syncDir(stage)); err != nil {
		return "", fmt.Errorf("cannot confirm that the update is saved on the disk: %w", err)
	}
	if err := p.RaiseMinimum(installedRelease); err != nil {
		return "", fmt.Errorf("release %d is installed, but its minimum release is possibly not saved on the disk: %w", installedRelease, err)
	}
	confirmed, err := p.Minimum()
	if err != nil {
		return "", fmt.Errorf("release %d is installed, but its minimum release cannot be read: %w", installedRelease, err)
	}
	if confirmed != installedRelease {
		return "", fmt.Errorf("release %d is installed, but the minimum release is %d. No files were removed", installedRelease, confirmed)
	}
	return fmt.Sprintf("The update is complete. The minimum release is now %d. No files were removed", installedRelease), nil
}
