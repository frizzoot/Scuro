package imagetransfer

import (
	"archive/tar"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"scuro/internal/helperipc"
	"scuro/internal/imagepublish"
	"scuro/internal/trust"
)

// A vault backup can be accompanied by the exact image build the vault is
// sealed to, as a plain bundle file (the four signed artifacts in one tar,
// the same shape `scuro build` hands to the publisher). The bundle is not
// secret and is not trusted: whoever puts it back verifies its signature
// under the host's own trust anchors.

func manifestDigest(data []byte) string {
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// findBuild returns the directory holding the build of image with this
// manifest digest: the installed image, or a build the helper kept.
func findBuild(imagesDir, image, digest string) (string, error) {
	dirs := []string{filepath.Join(imagesDir, image)}
	pins, _ := filepath.Glob(filepath.Join(imagesDir, ".pins", "vm-*"))
	for _, dir := range append(dirs, pins...) {
		f, err := os.Open(filepath.Join(dir, "manifest.json"))
		if err != nil {
			continue
		}
		data, err := io.ReadAll(io.LimitReader(f, 64<<10+1))
		f.Close()
		if err == nil && len(data) <= 64<<10 && manifestDigest(data) == digest {
			return dir, nil
		}
	}
	return "", fmt.Errorf("the image build the vault is sealed to (%s, %s) is not on this host", image, digest)
}

// SaveVaultImage writes the build of image with this manifest digest to the
// new file out. An existing file is never overwritten.
func SaveVaultImage(image, digest, out string) error {
	if !helperipc.ValidImageName(image) {
		return fmt.Errorf("invalid image name %q", image)
	}
	lock, err := imagepublish.ReadLock(helperipc.DefaultImagesDir, image)
	if err != nil {
		return err
	}
	if lock != nil {
		defer lock.Close()
	}
	dir, err := findBuild(helperipc.DefaultImagesDir, image, digest)
	if err != nil {
		return err
	}
	return saveBundle(dir, digest, out)
}

func saveBundle(dir, digest, out string) error {
	if _, err := os.Lstat(out); !errors.Is(err, os.ErrNotExist) {
		return errors.New("the image file already exists or cannot be checked. Choose a new path")
	}
	f, err := os.CreateTemp(filepath.Dir(out), ".scuro-vault-image-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	before, err := signed(root)
	if err != nil {
		return err
	}
	if err := writeBuildFiles(f, root); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	// The build may have been replaced or signed again while it was read. Only
	// its manifest and signature can change in place.
	after, err := signed(root)
	if err != nil {
		return err
	}
	if got, err := bundleDigest(f.Name()); err != nil || got != digest || after != before {
		return errors.New("the image build changed while it was being saved. Try again")
	}
	if err := os.Link(f.Name(), out); err != nil {
		return err
	}
	d, err := os.Open(filepath.Dir(out))
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// signed is the manifest and the signature of the build in root.
func signed(root *os.Root) (files [2]string, err error) {
	for i, name := range []string{"manifest.json", "manifest.sig"} {
		f, err := root.Open(name)
		if err != nil {
			return files, err
		}
		b, err := io.ReadAll(io.LimitReader(f, 64<<10+1))
		if err = errors.Join(err, f.Close()); err != nil {
			return files, err
		}
		files[i] = string(b)
	}
	return files, nil
}

// bundleDigest returns the manifest digest of a bundle file. Only the
// manifest is read; the signature is the helper's to check.
func bundleDigest(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h, err := tar.NewReader(f).Next()
	if err != nil || h.Name != "manifest.json" || h.Typeflag != tar.TypeReg || h.Size < 1 || h.Size > 64<<10 {
		return "", errors.New("the file is not a Scuro image bundle")
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return "", err
	}
	tr := tar.NewReader(f)
	if _, err := tr.Next(); err != nil {
		return "", err
	}
	data, err := io.ReadAll(io.LimitReader(tr, 64<<10+1))
	if err != nil {
		return "", err
	}
	return manifestDigest(data), nil
}

// VaultImage results.
const (
	VaultImagePresent   = "present"   // that build is already the installed image
	VaultImageInstalled = "installed" // installed under its name
	VaultImageKept      = "kept"      // kept beside a different installed build
)

// RestoreVaultImage puts the image build with this manifest digest, saved in
// bundle, back on this host for the vault that is sealed to it. When no
// image of that name is installed it is installed; otherwise, or when the
// host's release record refuses it, it is kept beside the installed one for
// `scuro vault upgrade`. Both steps run the root helper through sudo, which
// verifies the bundle; this function only chooses between them.
func RestoreVaultImage(ctx context.Context, image, digest, bundle string) (string, error) {
	return restoreVaultImage(ctx, image, digest, bundle, helperipc.DefaultImagesDir, helperPath)
}

func restoreVaultImage(ctx context.Context, image, digest, bundle, imagesDir, helper string) (string, error) {
	if !helperipc.ValidImageName(image) {
		return "", fmt.Errorf("invalid image name %q", image)
	}
	if os.Geteuid() == 0 {
		return "", errors.New("run as the normal Scuro user, not root. Only the last step uses sudo")
	}
	got, err := bundleDigest(bundle)
	if err != nil {
		return "", err
	}
	if got != digest {
		return "", fmt.Errorf("the bundle holds another image build (%s) than the one the vault is sealed to (%s)", got, digest)
	}
	installed := filepath.Join(imagesDir, image)
	if data, err := os.ReadFile(filepath.Join(installed, "manifest.json")); err == nil && manifestDigest(data) == digest {
		return VaultImagePresent, nil
	}
	// The helper runs as root, so it must not be replaceable by the user. The
	// fixed sudo path is not checked the way `scuro build` does not check it:
	// sudo is what the operator already trusts with their password.
	if err := trust.CheckProgram(helper, 0); err != nil {
		return "", fmt.Errorf("%s is not usable: %w", helper, err)
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Minute)
	defer cancel()
	auth := exec.CommandContext(ctx, sudoPath, "-v")
	auth.WaitDelay = 2 * time.Second
	auth.Stdin, auth.Stdout, auth.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := auth.Run(); err != nil {
		return "", fmt.Errorf("password check failed: %w", err)
	}
	run := func(args ...string) (string, error) {
		f, err := os.Open(bundle)
		if err != nil {
			return "", err
		}
		defer f.Close()
		var out strings.Builder
		cmd := exec.CommandContext(ctx, sudoPath, append([]string{"-n", "--", helper}, args...)...)
		cmd.WaitDelay = 2 * time.Second
		cmd.Stdin, cmd.Stdout, cmd.Stderr = f, io.Discard, &out
		err = cmd.Run()
		return strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(out.String()), "scuro-helper:")), err
	}
	if _, err := os.Lstat(installed); errors.Is(err, os.ErrNotExist) {
		if _, err := run("publish-image", "-name", image, "-create-only"); err == nil {
			return VaultImageInstalled, nil
		}
		// Usually the release record: this host has seen a newer build of
		// that name. Keeping the build needs no place in that order.
	}
	if msg, err := run("keep-image", "-digest", digest); err != nil {
		if msg == "" {
			msg = err.Error()
		}
		return "", errors.New(msg)
	}
	return VaultImageKept, nil
}
