//go:build linux

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"

	"scuro/internal/helper"
	"scuro/internal/helperipc"
	"scuro/internal/imageinventory"
	"scuro/internal/imagesig"
	"scuro/internal/kernelstore"
	"scuro/internal/policy"
)

// verifyRelease is used by the package builder and installer before either
// writes to an installed store. The archive cannot supply its own trust keys.
func verifyRelease(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("verify-release", flag.ContinueOnError)
	kernelKeys := fs.String("kernel-keys", kernelstore.DefaultKeys, "directory of the trusted kernel publisher keys")
	imageKeys := fs.String("image-keys", helperipc.DefaultImageKeysDir, "directory of the trusted image publisher keys")
	build := fs.Bool("build", false, "verify with local build publisher keys")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("usage: scuro-helper verify-release RELEASE_DIRECTORY")
	}
	dir := fs.Arg(0)
	var trustedKernelKeys []imagesig.PublicKey
	var err error
	if *build {
		trustedKernelKeys, err = helper.LoadTrustedKeys(*kernelKeys, false)
	} else {
		trustedKernelKeys, err = kernelstore.New(kernelstore.DefaultDir, *kernelKeys).Keys()
	}
	if err != nil {
		return fmt.Errorf("kernel publishers: %w", err)
	}
	trustedImageKeys, err := helper.LoadTrustedKeys(*imageKeys, !*build)
	if err != nil {
		return err
	}
	bundle, err := os.OpenFile(filepath.Join(dir, "cpu.tar"), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer bundle.Close()
	if st, err := bundle.Stat(); err != nil || !st.Mode().IsRegular() {
		return errors.New("CPU bundle must be a regular file")
	}
	tmp, err := os.MkdirTemp("", "scuro-release-kernel.")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	if err := kernelstore.Unpack(bundle, tmp); err != nil {
		return err
	}
	cpu, err := kernelstore.Verify(tmp, "cpu", trustedKernelKeys)
	if err != nil {
		return err
	}
	img, err := helper.LoadImage(dir, "debian", false, trustedImageKeys)
	if err != nil {
		return err
	}
	if img.Tier != policy.TierNative || img.Disk != nil || img.Release == 0 ||
		filepath.Base(img.Kernel) != "vmlinuz" || filepath.Base(img.Root) != "root.raw" {
		return errors.New("the debian image must be a native image with a signed release number")
	}
	if img.KernelSHA256 != cpu.KernelSHA256 {
		return errors.New("the debian image was built with a different CPU kernel")
	}
	if err := imageinventory.VerifyRoot(context.Background(), img); err != nil {
		return fmt.Errorf("debian image: %w", err)
	}
	fmt.Fprintf(out, "Verified CPU kernel %s (release %d) and the debian image (release %d)\n", cpu.Version, cpu.Release, img.Release)
	return nil
}
