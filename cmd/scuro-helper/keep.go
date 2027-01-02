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

// keepImage stores the exact image build an encrypted vault is sealed to,
// brought back from a backup, as a retained build beside the installed
// images. Like publish-image it is a local operation of root, run
// through sudo: only stdin carries data, and the bundle is verified under the
// host's installed trust anchors. Nothing can be started from it by name; it
// serves `scuro vault upgrade`, which moves the vault to the installed build.
func keepImage(args []string, in io.Reader, out io.Writer) error {
	if os.Geteuid() != 0 {
		return fmt.Errorf("keep-image requires root")
	}
	fs := flag.NewFlagSet("keep-image", flag.ContinueOnError)
	digest := fs.String("digest", "", "")
	images := fs.String("images", helperipc.DefaultImagesDir, "")
	keysDir := fs.String("image-keys", helperipc.DefaultImageKeysDir, "")
	vaults := fs.String("vaults", helperipc.DefaultVaultDir, "")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("keep-image accepts flags and a bundle on stdin")
	}
	// The name comes from the vault's own record, never from the caller, and
	// a build no vault needs is not kept.
	vault, name := helper.VaultNeedingImage(*vaults, *digest)
	if vault == "" || !helperipc.ValidImageName(name) {
		return fmt.Errorf("no encrypted vault on this host needs the image build %s", *digest)
	}
	if _, err := helper.LoadTrustedKeys(*keysDir, true); err != nil {
		return err // before the copy, which can take long
	}
	if _, err := imagepublish.Keep(*images, name, *digest, true, in, func(dir string) (string, error) {
		keys, err := helper.LoadTrustedKeys(*keysDir, true)
		if err != nil {
			return "", err
		}
		return helper.VerifyImageDir(dir, name, true, keys)
	}); err != nil {
		return err
	}
	fmt.Fprintf(out, "Kept the build of %s that vault %s needs\n", name, vault)
	return nil
}
