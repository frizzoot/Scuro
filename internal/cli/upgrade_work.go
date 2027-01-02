package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"scuro/internal/app"
	"scuro/internal/buildinfo"
	"scuro/internal/buildinspect"
	"scuro/internal/fit"
	"scuro/internal/helper"
	"scuro/internal/helperipc"
	"scuro/internal/imagebuild"
	"scuro/internal/imagesig"
	"scuro/internal/term"
	"scuro/internal/upgrade"
)

// Free disk space that the steps need, on the safe side.
const (
	kernelBuildBytes = 15 << 30 // docs/getting-started.md
	driverBuildBytes = 3 << 30
	// The build of an image keeps the packages, the unpacked system and the
	// result, next to the installed image.
	imageBuildFactor = 6
	imageBuildBytes  = 3 << 30
)

// hostWork changes the kernels and images of this host with the same steps as
// scuro kernel build, scuro build and scuro gpu setup.
type hostWork struct {
	downloads sync.WaitGroup // of the image packages, in the background
}

func (*hostWork) facts(d app.UpgradeDeps) (*app.UpgradeFacts, error) { return app.ReadUpgradeFacts(d) }

func (*hostWork) check(u *upgrader, steps []upgrade.Item) error {
	for _, i := range steps {
		if i.Component != upgrade.Images || i.Action != upgrade.Rebuild || isPortable(i) {
			continue
		}
		spec, err := u.spec(i.Name)
		if err != nil {
			return err
		}
		if err := checkBuildTools(spec, u.root); err != nil {
			return err
		}
		if err := localImageKeyTrusted(i.Name); err != nil {
			return err
		}
	}
	builds := func(name string) bool {
		return slices.ContainsFunc(steps, func(i upgrade.Item) bool { return kernelStep(i) && i.Name == name && i.Action == upgrade.Rebuild })
	}
	if builds("cpu") {
		if err := checkCPUKernelPrograms(); err != nil {
			return hint(err, "Read the host requirements in scuro help guide getting-started")
		}
	}
	if builds("driver") {
		if err := checkGPUPrograms(!builds("gpu")); err != nil {
			return hint(err, "Read the host requirements in scuro help guide gpu")
		}
	}
	if problems := fit.Current().Check(fit.Need{Who: "The upgrade", Disks: u.diskNeeds(steps)}); len(problems) > 0 {
		less := "Free some space, or upgrade one component at a time with -only"
		if u.o.image != "" { // that is one component
			less = "Free some space, then run the same command again"
		}
		return hint(errors.New(problems[0]), append(problems[1:], less)...)
	}
	return nil
}

// diskNeeds estimates the disk space of all steps together.
func (u *upgrader) diskNeeds(steps []upgrade.Item) []fit.Disk {
	var out []fit.Disk
	add := func(dir string, bytes uint64, what string) {
		out = append(out, fit.Disk{Dir: dir, Bytes: bytes, What: what})
	}
	kernel := false
	for _, i := range steps {
		size := u.facts.ImageBytes[i.Name]
		switch {
		case kernelStep(i) && i.Name == "driver":
			add(app.KernelWorkDir(), driverBuildBytes, "the GPU driver build")
		case kernelStep(i) && i.Action == upgrade.Rebuild && !kernel:
			kernel = true // one build after another, and most of it is temporary
			add(app.KernelWorkDir(), kernelBuildBytes, "the kernel build")
		case i.Component == upgrade.Images:
			add(helperipc.DefaultImagesDir, size, "the image "+i.Name)
			if i.Action == upgrade.Rebuild {
				dir := u.root
				if isPortable(i) {
					dir, _ = userStateDir()
				}
				add(dir, max(size*imageBuildFactor, imageBuildBytes), "the build of "+i.Name)
			}
		case i.Action == upgrade.UpgradeVault && u.o.backupDir != "":
			bytes := u.facts.VaultBytes[i.Name]
			for _, m := range u.facts.Machines {
				if m.Name == i.Name {
					bytes += u.facts.ImageBytes[m.Image]
				}
			}
			add(u.o.backupDir, bytes, "the backup of "+i.Name)
		}
	}
	return out
}

// spec loads the build file of an image. The image uses the selected kernel of
// its kind, whatever SCURO_KERNEL says, because that is what the plan compares.
func (u *upgrader) spec(name string) (*imagebuild.Spec, error) {
	spec, err := imagebuild.LoadSpec(u.specs[name])
	if err != nil {
		return nil, fmt.Errorf("cannot read the build file of %s: %w", name, err)
	}
	spec.Kernel = chooseBuildKernel(spec.Kernel, spec.NVIDIA, "", false)
	return spec, spec.Validate()
}

// localImageKeyTrusted checks before a long build that this host accepts images
// that the user's own key signs.
func localImageKeyTrusted(name string) error {
	path := filepath.Join(app.DefaultKeyDir(), pubFile)
	remedy := "Check the key with: scuro image key-status -name " + name + ". If there is no key pair, run: scuro image keygen. Then trust it for this name: scuro image trust-local -scope " + name
	data, err := app.ReadSmallFile(path, 16<<10)
	if err != nil {
		return hint(fmt.Errorf("cannot read the image signing key: %w", err), remedy)
	}
	mine, err := imagesig.ParsePublic(data)
	if err != nil {
		return hint(fmt.Errorf("cannot use the image signing key: %w", err), remedy)
	}
	keys, err := helper.LoadTrustedKeys(helperipc.DefaultImageKeysDir, true)
	if err != nil {
		return fmt.Errorf("cannot check the trusted image keys: %w", err)
	}
	if !slices.ContainsFunc(keys, func(k imagesig.PublicKey) bool { return k.ID == mine.ID && k.Allows(name) }) {
		return hint(fmt.Errorf("this host does not trust the local image signing key for %s, so a new build cannot be installed", name), remedy)
	}
	return nil
}

// prepare builds the programs that go into the images, and downloads the
// packages of the images while a kernel compiles.
func (h *hostWork) prepare(u *upgrader, steps []upgrade.Item) error {
	var specs []*imagebuild.Spec
	kernel := false
	for _, i := range steps {
		kernel = kernel || i.Component == upgrade.Kernel && i.Action == upgrade.Rebuild
		if i.Component == upgrade.Images && i.Action == upgrade.Rebuild && !isPortable(i) {
			spec, err := u.spec(i.Name)
			if err != nil {
				return err
			}
			specs = append(specs, spec)
		}
	}
	if len(specs) == 0 {
		return nil
	}
	if err := u.builder().PreparePrograms(); err != nil {
		return err
	}
	// An image with another agent would be out of date again at once.
	want := buildinfo.Current().Agent
	if id, err := buildinspect.Inspect(filepath.Join(u.root, "bin", "scuro-agent")); err != nil || want != "" && id.Agent != want {
		remedy := "Install this directory with sh packaging/install.sh, or use the directory that Scuro was installed from (-root DIR)"
		return hint(errors.New("the guest agent in "+u.root+" is not the one of the installed Scuro"), remedy)
	}
	if !kernel {
		return nil
	}
	quiet := newImageBuilder(u.root, "", io.Discard, io.Discard)
	h.downloads.Go(func() {
		for _, spec := range specs {
			if spec.System != nil {
				_ = quiet.DownloadSystem(spec) // the build tries again and reports
			}
		}
	})
	return nil
}

// builder makes images whose first start raises the oldest release that may
// start. Until then the vaults that open for the previous build still start.
func (u *upgrader) builder() *imagebuild.Builder {
	b := newImageBuilder(u.root, filepath.Join(app.DefaultKeyDir(), keyFile), u.out, u.err)
	b.DeferMinRelease = true
	return b
}

func (*hostWork) kernel(u *upgrader, i upgrade.Item) error {
	if i.Action == upgrade.Rebuild {
		return done(buildKernel(kernelBuildOptions{kind: i.Name, install: true, reuse: true}, u.out, u.err))
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	bundle := u.facts.KernelBundles[i.Name]
	if rc := app.RunTool(u.out, u.err, "sudo", self, "kernel", "install", i.Name, bundle); rc != 0 {
		return fmt.Errorf("the %s kernel of the package was not selected", strings.ToUpper(i.Name))
	}
	return nil
}

func (h *hostWork) image(u *upgrader, i upgrade.Item) error {
	if isPortable(i) {
		return u.rebuildImage(i.Name)
	}
	if i.Action == upgrade.Rebuild {
		h.downloads.Wait()
		spec, err := u.spec(i.Name)
		if err != nil {
			return err
		}
		b := u.builder()
		b.ProgramsReady = true // prepare built and checked them
		return b.Build(spec)
	}
	b := u.builder()
	b.Helper = helperipc.HostProgram("scuro-helper")
	if err := b.Publish(u.facts.ImageBundles[i.Name], i.Name); err != nil {
		return err
	}
	term.UIOK(u.out, "Installed the image %s (%s)", i.Name, i.Available)
	return nil
}

func (*hostWork) gpu(u *upgrader, kernel bool, driver string) error {
	return done(gpuSetup(gpuSetupOptions{driver: driver, keepKernel: !kernel, yes: true}, u.out, u.err))
}

func (*hostWork) backup(name, recipientFile, path string) error {
	saved, err := app.BackupVaultFile(context.Background(), app.VaultBackup{Name: name, RecipientFile: recipientFile, File: path})
	if err != nil {
		return err
	}
	if err := saveVaultImage(context.Background(), name, saved.Boot, path+".image"); err != nil {
		return fmt.Errorf("its image build was not saved: %w", err)
	}
	return nil
}

// done turns the exit status of a command that reports its own errors into an
// error.
func done(rc int) error {
	if rc != 0 {
		return errReported
	}
	return nil
}
