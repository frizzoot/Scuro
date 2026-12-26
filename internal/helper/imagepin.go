package helper

import (
	"errors"
	"io"
	"os"
	"path/filepath"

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
		return nil, errors.New("image or publisher changed since review. Repeat the update preview")
	}
	pin, err := pinNativeImage(images, name, "/sys/fs/cgroup/scuro-kept-image", old, root)
	if err != nil {
		return nil, err
	}
	if err := syncVaultDir(filepath.Dir(pin.Path)); err != nil {
		pin.Remove()
		return nil, err
	}
	return pin, nil
}
