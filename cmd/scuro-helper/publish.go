//go:build linux

package main

import (
	"flag"
	"fmt"
	"io"
	"os"

	"scuro/internal/helper"
	"scuro/internal/helperipc"
	"scuro/internal/imagepublish"
)

// This is a local operation that root runs through sudo, not an IPC
// request. Only stdin carries builder data; the helper chooses staged paths and
// verifies the signature under the host's installed trust anchors before commit.
func publishImage(args []string, in io.Reader, out io.Writer) error {
	if os.Geteuid() != 0 {
		return fmt.Errorf("publish-image requires root")
	}
	fs := flag.NewFlagSet("publish-image", flag.ContinueOnError)
	name := fs.String("name", "", "")
	images := fs.String("images", helperipc.DefaultImagesDir, "")
	minimum := fs.String("min-release", helperipc.DefaultMinReleaseDir, "")
	keysDir := fs.String("image-keys", helperipc.DefaultImageKeysDir, "")
	vaults := fs.String("vaults", helperipc.DefaultVaultDir, "")
	from := fs.String("update-from", "", "expected installed manifest")
	to := fs.String("update-to", "", "expected replacement manifest")
	signer := fs.String("publisher", "", "expected key ID for the installed and the new build")
	replaces := fs.String("replaces", "", "refuse to replace another build than the one with this manifest")
	createOnly := fs.Bool("create-only", false, "refuse an existing image")
	deferMinimum := fs.Bool("defer-min-release", false, "raise the minimum release when a VM first starts the image, not now")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("publish-image accepts flags and a bundle on stdin")
	}
	if _, err := helper.LoadTrustedKeys(*keysDir, true); err != nil {
		return err // before the copy, which can take long
	}
	p := imagepublish.Publisher{ImagesDir: *images, Name: *name, RequireRoot: true, CreateOnly: *createOnly, DeferMinimum: *deferMinimum,
		Validate: func(parent, n string) (uint64, error) {
			keys, err := helper.LoadTrustedKeys(*keysDir, true)
			if err != nil {
				return 0, err
			}
			img, err := helper.LoadImage(parent, n, true, keys)
			if err != nil {
				return 0, err
			}
			if img.Disk != nil {
				return 0, fmt.Errorf("native bundles cannot contain imported disks")
			}
			return img.Release, nil
		},
		Minimum: func() (uint64, error) { return helper.ReadMinRelease(*minimum, *name, true) },
		KeepReplaced: func() error {
			_, err := helper.KeepForVault(*images, *vaults, *name, true)
			return err
		},
		RaiseMinimum: func(r uint64) error { return helper.RaiseMinRelease(*minimum, *name, r, true) },
	}
	if *from != "" || *to != "" || *signer != "" && *replaces == "" {
		if *createOnly || *from == "" || *to == "" || *signer == "" {
			return fmt.Errorf("incomplete update selection")
		}
		p.BeforeUpdate = func(stage string) (io.Closer, error) {
			current, err := helper.LoadTrustedKeys(*keysDir, true)
			if err != nil {
				return nil, err
			}
			return helper.PinImageUpdate(*images, stage, *name, *from, *to, *signer, true, current)
		}
	}
	if *replaces != "" {
		if *createOnly || p.BeforeUpdate != nil {
			return fmt.Errorf("-replaces does not go with another selection")
		}
		if *signer == "" {
			return fmt.Errorf("-replaces needs -publisher")
		}
		p.BeforeUpdate = func(stage string) (io.Closer, error) {
			current, err := helper.LoadTrustedKeys(*keysDir, true)
			if err != nil {
				return nil, err
			}
			return io.NopCloser(nil), helper.CheckReplaced(*images, stage, *vaults, *name, *replaces, *signer, true, current)
		}
	}
	committed, err := p.Publish(in)
	if err != nil && committed {
		return fmt.Errorf("image %s is installed, but finalization failed: %w", *name, err)
	}
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "Atomically installed %s\n", *name)
	return nil
}
