package helper

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"scuro/internal/digest"
	"scuro/internal/helperipc"
	"scuro/internal/imagesig"
	"scuro/internal/imagework"
)

// pinNativeImage keeps the complete authenticated bundle at stable inodes.
// Caller holds the image's shared publication lock until this returns. The
// lease covers reservation, launch and the entire VM lifetime; the cgroup
// reference covers surviving descendants if the helper crashes.
func pinNativeImage(imagesDir, image, group string, img *Image, requireRoot bool) (*imagework.Dir, error) {
	pin, err := imagework.Create(filepath.Join(imagesDir, ".pins"), imagework.Record{
		Version: 1, Kind: imagework.Pin, Image: image, Digest: img.ManifestDigest, Group: group, Phase: "pinned",
	}, requireRoot)
	if err != nil {
		return nil, err
	}
	srcDir := filepath.Dir(img.Kernel)
	linked := map[string]bool{}
	for _, file := range []struct{ name, src string }{
		{"manifest.json", filepath.Join(srcDir, "manifest.json")}, {"manifest.sig", filepath.Join(srcDir, "manifest.sig")},
		{filepath.Base(img.Kernel), img.Kernel}, {filepath.Base(img.Root), img.Root},
	} {
		if linked[file.name] {
			continue
		}
		if err := os.Link(file.src, filepath.Join(pin.Path, file.name)); err != nil {
			pin.Remove()
			return nil, err
		}
		linked[file.name] = true
	}
	if err := pin.Sync(); err != nil {
		pin.Remove()
		return nil, err
	}
	img.Kernel, img.Root = filepath.Join(pin.Path, filepath.Base(img.Kernel)), filepath.Join(pin.Path, filepath.Base(img.Root))
	return pin, nil
}

// PinImageUpdate binds approval to both manifest digests and the same trusted
// publisher under the publication lock. Keep the old inodes for vault reseal.
func PinImageUpdate(images, stage, name, from, to, signer string, root bool, keys []imagesig.PublicKey) (io.Closer, error) {
	old, err := LoadImage(images, name, root, keys)
	if err != nil {
		return nil, err
	}
	next, err := LoadImage(stage, name, root, keys)
	if err != nil {
		return nil, err
	}
	if old.Disk != nil || next.Disk != nil || old.ManifestDigest != from || next.ManifestDigest != to || old.Signer != signer || next.Signer != signer || next.Release <= old.Release {
		return nil, errors.New("the image or its publisher changed after the review. Run the update again")
	}
	return keepBuild(images, name, old, root)
}

// CheckReplaced refuses to replace another build of name than the one with the
// manifest from, and keeps that build if a vault needs it. Both the installed
// build and the new one in stage must have the signature of signer, the key
// that was reviewed. The manifest alone does not show this, because another key
// can sign the same manifest. Call it with the image's exclusive lock held.
func CheckReplaced(images, stage, vaults, name, from, signer string, root bool, keys []imagesig.PublicKey) error {
	old, err := LoadImage(images, name, root, keys)
	if err != nil {
		return err
	}
	if old.ManifestDigest != from {
		return errors.New("another build of this image was installed after the review. Nothing was replaced")
	}
	next, err := LoadImage(stage, name, root, keys)
	if err != nil {
		return err
	}
	if old.Signer != signer || next.Signer != signer {
		return errors.New("the signing key of this image changed after the review. Nothing was replaced")
	}
	_, err = KeepForVault(images, vaults, name, root)
	return err
}

// keepBuild pins a build that no VM uses, so that only a vault that needs it
// keeps it from being reclaimed.
func keepBuild(images, name string, img *Image, root bool) (*imagework.Dir, error) {
	pin, err := pinNativeImage(images, name, imagework.KeptGroup, img, root)
	if err != nil {
		return nil, err
	}
	if err := syncVaultDir(filepath.Dir(pin.Path)); err != nil {
		pin.Remove()
		return nil, err
	}
	return pin, nil
}

// KeepForVault keeps the installed build of name beside the installed images
// when an encrypted vault under vaults needs it. Call it before that build is
// replaced, signed again or removed, with the image's exclusive lock held. A
// start keeps its build itself, so this is for a vault that was restored and
// never started. If it cannot be told what a vault needs, the build is kept.
//
// A build that is kept already is enough only with the same signature: images
// with different names can have the same manifest, and a vault opens only with
// the build that was signed for its image.
//
// The signature is not checked here: a key that the host does not trust now
// can be trusted again. A build with missing or damaged files is not kept,
// because it opens no vault.
func KeepForVault(images, vaults, name string, root bool) (kept bool, err error) {
	if !helperipc.ValidImageName(name) {
		return false, fmt.Errorf("helper: %q is not a valid image name", name)
	}
	dir := filepath.Join(images, name)
	build, err := manifestDigest(dir, root)
	if err != nil {
		return false, nil
	}
	refs, unknown := vaultImageReferences(vaults, "", root, func(vault string) string {
		if dir, err := resolveVault(vaults, vault, root); err == nil {
			return dir
		}
		return filepath.Join(vaults, vault)
	})
	if unknown == "" && refs[build] == "" {
		return false, nil
	}
	img, err := buildFiles(dir, build, root)
	if err != nil {
		return false, nil
	}
	copies, err := samePins(images, dir, build, root)
	if err != nil {
		return false, err
	}
	if len(copies) > 0 {
		return true, nil // from a VM or an earlier replacement
	}
	pin, err := keepBuild(images, name, img, root)
	if err != nil {
		return false, fmt.Errorf("helper: an encrypted vault needs the installed build of %s, and it could not be kept: %w", name, err)
	}
	return true, pin.Close()
}

// samePins lists the complete pins of the signed build in dir: the same manifest
// with the same signature. dir itself is not in the list.
func samePins(images, dir, build string, root bool) ([]string, error) {
	pins := filepath.Join(images, ".pins")
	ents, err := os.ReadDir(pins)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	sig, err := readOwned(filepath.Join(dir, "manifest.sig"), imagesig.MaxSignatureFile, root)
	if err != nil {
		return nil, err
	}
	var same []string
	for _, e := range ents {
		pin := filepath.Join(pins, e.Name())
		if !e.IsDir() || !strings.HasPrefix(e.Name(), imagework.Pin) || pin == dir {
			continue
		}
		if s, err := readOwned(filepath.Join(pin, "manifest.sig"), imagesig.MaxSignatureFile, root); err != nil || !bytes.Equal(s, sig) {
			continue
		}
		if _, err := buildFiles(pin, build, root); err == nil {
			same = append(same, pin)
		}
	}
	return same, nil
}

// buildFiles finds the files of the native build in dir. It refuses another
// build than want, and a kernel that is not the one in the manifest. The
// guest checks the root filesystem.
func buildFiles(dir, want string, root bool) (*Image, error) {
	data, err := readOwned(filepath.Join(dir, "manifest.json"), 64<<10, root)
	if err != nil {
		return nil, err
	}
	if sum := sha256.Sum256(data); "sha256:"+hex.EncodeToString(sum[:]) != want {
		return nil, errors.New("another image build")
	}
	var m Manifest
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, err
	}
	if !helperipc.ValidImageName(m.Kernel) || !helperipc.ValidImageName(m.Root) {
		return nil, errors.New("not a native image")
	}
	img := &Image{ManifestDigest: want, Kernel: filepath.Join(dir, m.Kernel), Root: filepath.Join(dir, m.Root)}
	for _, p := range []string{filepath.Join(dir, "manifest.sig"), img.Kernel, img.Root} {
		if err := checkOwned(p, false, root); err != nil {
			return nil, err
		}
	}
	if sum, err := digest.File(img.Kernel); err != nil {
		return nil, err
	} else if hex.EncodeToString(sum[:]) != m.KernelSHA256 {
		return nil, errors.New("the kernel does not match the manifest")
	}
	return img, nil
}
