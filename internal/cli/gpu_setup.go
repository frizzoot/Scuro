package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"

	"scuro/internal/app"
	"scuro/internal/gpu"
	"scuro/internal/helper"
	"scuro/internal/helperipc"
	"scuro/internal/imagesig"
	"scuro/internal/kernelstore"
	"scuro/internal/policy"
	"scuro/internal/secret"
	"scuro/internal/term"
)

// This commit is the target of NVIDIA's signed tag for app.DefaultNvidiaDriver.
const defaultNvidiaSource = "d8257d95ae5fed364163e4df51db66df8b1ee0d2"

func checkGPUPrograms(keepKernel bool) error {
	programs := []string{"make", "cc", "strip", "modinfo", "curl", "gpg", "gpgv", "dpkg-deb", "sha256sum", "flock", "mkfs.erofs", "veritysetup", "sudo"}
	if !keepKernel {
		programs = append(programs, "gcc", "flex", "bison", "bc", "zstd", "xz", "openssl", "perl", "pkg-config")
	}
	return checkBuildPrograms(programs, !keepKernel)
}

// checkCPUKernelPrograms checks what images/kernel/build-kernel.sh needs for a
// kernel without modules.
func checkCPUKernelPrograms() error {
	return checkBuildPrograms([]string{"make", "gcc", "curl", "gpg", "tar", "flex", "bison", "bc", "zstd", "xz", "perl", "pkg-config", "sudo"}, true)
}

// checkBuildPrograms names the programs that the host does not have, and checks
// the development files that a kernel build needs if headers is set.
func checkBuildPrograms(programs []string, headers bool) error {
	var missing []string
	for _, name := range programs {
		if _, err := exec.LookPath(name); err != nil {
			missing = append(missing, name)
		}
	}
	if len(missing) != 0 {
		return fmt.Errorf("missing build tools: %s", strings.Join(missing, ", "))
	}
	if headers {
		if err := exec.Command("pkg-config", "--exists", "libelf", "openssl").Run(); err != nil {
			return errors.New("missing development files for libelf or OpenSSL")
		}
	}
	return nil
}

// gpuVolumeKey validates the actual key consumed by build-volume.sh. Only
// the default, per-user key may be generated on first use.
func gpuVolumeKey(path string, local bool) (imagesig.PublicKey, bool, error) {
	priv, err := loadSigningKey(path)
	if err != nil && (!local || !errors.Is(err, os.ErrNotExist)) {
		return imagesig.PublicKey{}, false, err
	}
	if priv != nil {
		defer priv.Destroy()
	}
	if !local {
		return priv.Public(), false, nil
	}
	pubPath := filepath.Join(filepath.Dir(path), pubFile)
	data, pubErr := app.ReadSmallFile(pubPath, 16384)
	if pubErr != nil && !errors.Is(pubErr, os.ErrNotExist) {
		return imagesig.PublicKey{}, false, pubErr
	}
	if priv == nil {
		if errors.Is(pubErr, os.ErrNotExist) {
			if _, err := os.Lstat(pubPath); errors.Is(err, os.ErrNotExist) {
				return imagesig.PublicKey{}, true, nil
			}
		}
		return imagesig.PublicKey{}, false, fmt.Errorf("restore the private key matching %s", pubPath)
	}
	pub := priv.Public()
	if pubErr == nil {
		onDisk, err := imagesig.ParsePublic(data)
		if err != nil || onDisk.ID != pub.ID {
			return imagesig.PublicKey{}, false, fmt.Errorf("%s does not match %s", pubPath, path)
		}
	}
	return pub, false, nil
}

func makeGPUVolumeKey(path string) (imagesig.PublicKey, error) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return imagesig.PublicKey{}, err
	}
	_, private, err := imagesig.Generate()
	if err != nil {
		return imagesig.PublicKey{}, err
	}
	defer secret.Wipe(private)
	if err := publishLocalKey(path, private, 0o600); err != nil && !errors.Is(err, os.ErrExist) {
		return imagesig.PublicKey{}, err
	}
	pub, _, err := gpuVolumeKey(path, true)
	if err != nil {
		return imagesig.PublicKey{}, err
	}
	if err := publishLocalKey(filepath.Join(dir, pubFile), imagesig.MarshalPublic(pub), 0o644); err != nil && !errors.Is(err, os.ErrExist) {
		return imagesig.PublicKey{}, err
	}
	pub, _, err = gpuVolumeKey(path, true)
	return pub, err
}

const gpuImageKeysDir = helperipc.DefaultImageKeysDir

func gpuVolumeKeyTrusted(key imagesig.PublicKey, driver string) (bool, error) {
	keys, err := helper.LoadTrustedKeys(gpuImageKeysDir, true)
	if err != nil {
		return false, err
	}
	prefix := "nvidia-" + strings.ReplaceAll(driver, ".", "-") + "-"
	for _, trusted := range keys {
		if trusted.ID != key.ID {
			continue
		}
		if len(trusted.Scope) == 0 {
			return true, nil
		}
		for _, scope := range trusted.Scope {
			if stem, wildcard := strings.CutSuffix(scope, "*"); wildcard && strings.HasPrefix(prefix, stem) {
				return true, nil
			}
		}
	}
	return false, nil
}

// The trust record grants only NVIDIA volume names and never replaces an
// existing administrator key, including if another setup runs concurrently.
func trustGPUVolumeKey(path string, pub imagesig.PublicKey, stdout, stderr io.Writer) error {
	data := append(imagesig.MarshalPublic(pub), []byte("scope nvidia-*\nusage volume\n")...)
	if err := publishTrustedKey(path, data, stdout, stderr); err != nil {
		return fmt.Errorf("could not trust the NVIDIA volume key: %w", err)
	}
	term.UIOK(stdout, "Trusted the NVIDIA volume key")
	return nil
}

// supportedGPUs lists the host's graphics cards that VMs can use.
func supportedGPUs(sys gpu.Sysfs) []gpu.Device {
	cards, _ := sys.Display()
	return slices.DeleteFunc(cards, func(d gpu.Device) bool { return !d.Supported() })
}

// refuseUnsupportedGPU refuses a named card of this host that VMs cannot use,
// before a long import or build writes a policy that cannot start. A card that
// is not in this host can belong to another one.
func refuseUnsupportedGPU(sys gpu.Sysfs, addrs ...string) error {
	for _, a := range addrs {
		if !policy.ValidPCIAddr(a) {
			continue // the policy check reports it, and auto names no card
		}
		if d, _ := sys.Info(a); d.IsDisplay() && !d.Supported() {
			return gpu.UnsupportedError(a, d.Vendor)
		}
	}
	return nil
}

// gpuSetupCmd builds what a GPU VM needs on this host, in the order the
// docs used to list by hand: the GPU kernel, NVIDIA's open modules signed for
// it, the signed driver volume, and the debian-gpu policy.
func gpuSetupCmd(args []string, sys gpu.Sysfs, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("gpu setup", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	driver := fs.String("driver", app.DefaultNvidiaDriver, "NVIDIA driver `VERSION`")
	keepKernel := fs.Bool("keep-kernel", false, "Use the selected GPU kernel and its retained build")
	rebuild := fs.Bool("rebuild-kernel", false, "Build the GPU kernel again even if a new build would be the same")
	yes := fs.Bool("y", false, "Do not ask before starting")
	help := func(w io.Writer) {
		fmt.Fprint(w, usageOf("gpu setup"))
		WriteFlags(w, fs)
	}
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		if errors.Is(err, flag.ErrHelp) {
			help(stdout)
			return 0
		}
		help(stderr)
		return 2
	}
	if len(supportedGPUs(sys)) == 0 {
		term.UIErr(stderr, "This host has no GPU for VMs. "+gpu.Needs, "CPU VMs do not need GPU setup")
		return 1
	}
	return gpuSetup(gpuSetupOptions{driver: *driver, keepKernel: *keepKernel, rebuild: *rebuild, yes: *yes, policy: true}, stdout, stderr)
}

// gpuSetupOptions says what gpuSetup makes.
type gpuSetupOptions struct {
	driver              string // NVIDIA driver version
	keepKernel, rebuild bool
	yes                 bool
	policy              bool // write the debian-gpu policy if there is none
}

func gpuSetup(o gpuSetupOptions, stdout, stderr io.Writer) int {
	if o.keepKernel && o.rebuild {
		term.UIErr(stderr, "Choose either -keep-kernel or -rebuild-kernel")
		return 2
	}
	if !validDriverVersion(o.driver) {
		term.UIErr(stderr, fmt.Sprintf("%q is not a driver version like %s", o.driver, app.DefaultNvidiaDriver))
		return 2
	}
	if os.Geteuid() == 0 {
		term.UIErr(stderr, "Run GPU setup as a normal user, not as root", "Run it without sudo. It asks for sudo when it needs it")
		return 1
	}
	root, installed, err := app.ExecutableToolRoot()
	if err == nil {
		err = app.CheckToolFiles(root, installed, "packaging/ui.sh", "images/build-volume.sh", "images/gpu/build-driver.sh", "images/gpu/build-nvidia-modules.sh", "images/gpu/vram-wipe.c")
	}
	if err != nil {
		term.UIErr(stderr, "Cannot use the GPU build files: "+term.ErrText(err), "Install Scuro again, or use the binary from a Scuro checkout")
		return 1
	}
	if err := checkGPUPrograms(o.keepKernel); err != nil {
		term.UIErr(stderr, term.ErrText(err), "Read the host requirements in scuro help guide gpu")
		return 1
	}
	dir := app.DefaultKeyDir()
	if dir == "" {
		term.UIErr(stderr, "Cannot find the signing key directory")
		return 1
	}
	if !o.keepKernel {
		if err := checkGPUKernelKey(dir); err != nil {
			hint := "Inspect the kernel signing key files in " + dir + ". If the host has a different trusted key, restore the matching signing key or ask the administrator to review the trust entry"
			if strings.Contains(err.Error(), "privkey-v2") {
				hint = oldKeyHint(kernelKeyFile, kernelPubFile, dir, "The next build makes a new key")
			}
			term.UIErr(stderr, "Cannot use the kernel signing key: "+term.ErrText(err), hint)
			return 1
		}
	}
	keyPath := os.Getenv("SCURO_IMAGE_KEY")
	localKey := keyPath == ""
	if localKey {
		keyPath = filepath.Join(dir, keyFile)
	}
	pub, makeKey, err := gpuVolumeKey(keyPath, localKey)
	if err != nil {
		var hint string
		if localKey && strings.Contains(err.Error(), "privkey-v2") {
			hint = oldKeyHint(keyFile, pubFile, dir, "Then run the same scuro gpu setup command again. It makes a new local image signing key")
		}
		term.UIErr(stderr, "Cannot use the image signing key: "+term.ErrText(err), hint)
		return 1
	}
	trusted, err := gpuVolumeKeyTrusted(pub, o.driver)
	if err != nil {
		term.UIErr(stderr, "Cannot check the trusted image keys: "+term.ErrText(err))
		return 1
	}
	trustPath := filepath.Join(gpuImageKeysDir, fmt.Sprintf("gpu-uid-%d.pub", os.Getuid()))
	if !trusted {
		if _, err := os.Lstat(trustPath); !errors.Is(err, os.ErrNotExist) {
			term.UIErr(stderr, "A different NVIDIA volume trust record already exists, or cannot be checked: "+trustPath, "Ask the administrator to review the existing trust record")
			return 1
		}
	}
	work := app.KernelWorkDir()
	store := kernelstore.New(app.KernelStoreDir, app.KernelKeysDir)
	var selected *kernelstore.Info
	var build string
	pickBuild := func() error {
		var err error
		selected, err = store.Current("gpu")
		if err == nil {
			build, err = app.RetainedKernelBuild(work, selected)
		}
		return err
	}
	if o.keepKernel {
		if err := pickBuild(); err != nil {
			term.UIErr(stderr, "Cannot reuse the selected GPU kernel: "+term.ErrText(err),
				"Verify and select "+filepath.Join(work, "scuro-kernel-gpu.tar")+", or run scuro gpu setup without -keep-kernel")
			return 1
		}
	}
	reuse := o.keepKernel
	// Without a selected kernel and its build there is nothing to reuse.
	if !reuse && !o.rebuild && pickBuild() == nil {
		uiProgress(stdout, "Checking whether the selected GPU kernel is up to date")
		var reason string
		if reuse, reason, err = app.KernelIsCurrent(app.KernelBuildScript(), "gpu", build, false); err != nil {
			term.UIErr(stderr, "Cannot check for a newer kernel: "+term.ErrText(err), "Use the selected kernel with -keep-kernel, or build it again with -rebuild-kernel")
			return 1
		}
		term.UINote(stdout, "%s", reason)
	}
	steps := []string{"Build the GPU kernel (" + kernelBuildTime + ")"}
	if reuse {
		steps[0] = "Use the selected GPU kernel and its retained build"
	}
	// In the order the steps run below: the key first, then its trust.
	if !trusted {
		steps = append([]string{"Ask for sudo to trust the public key for NVIDIA driver volumes"}, steps...)
	}
	if makeKey {
		steps = append([]string{"Create a local image signing key"}, steps...)
	}
	steps = append(steps,
		"Build NVIDIA's open kernel modules "+o.driver+" for it",
		"Build and install the signed NVIDIA driver volume")
	if !reuse {
		steps = append(steps, "Select the new GPU kernel")
	}
	if o.policy {
		steps = append(steps, "Write the debian-gpu policy")
	}
	uiProgress(stdout, "GPU setup steps")
	for i, s := range steps {
		fmt.Fprintf(stdout, "    %d. %s\n", i+1, s)
	}
	if !o.yes {
		if !canPrompt(stdout) {
			term.UIErr(stderr, "GPU setup builds for a long time and asks for sudo. Run it in a terminal, or add -y")
			return 1
		}
		if !confirmYes(os.Stdin, stdout, "Start GPU setup?") {
			term.UINote(stdout, "Nothing was changed")
			return 1
		}
	}
	if makeKey {
		pub, err = makeGPUVolumeKey(keyPath)
		if err != nil {
			term.UIErr(stderr, "Cannot make the image signing key: "+term.ErrText(err))
			return 1
		}
		term.UIOK(stdout, "Made the local image signing key")
	}
	if !trusted {
		if err := trustGPUVolumeKey(trustPath, pub, stdout, stderr); err != nil {
			// Another authorized setup may have installed the same key first.
			if ok, _ := gpuVolumeKeyTrusted(pub, o.driver); !ok {
				term.UIErr(stderr, term.ErrText(err))
				return 1
			}
		}
	}
	self, err := os.Executable()
	if err != nil {
		term.UIErr(stderr, term.ErrText(err))
		return 1
	}
	const again = "Read the messages above, fix the problem and run the same command again"
	// The modules and the driver volume are for one kernel. GPU VMs can start
	// during the build, because the new kernel is selected after its volume is
	// installed.
	var kernelSHA string
	driverFor := func(build string) int {
		kernel := filepath.Join(build, "arch", "x86", "boot", "bzImage")
		info, err := kernelstore.Inspect(kernel)
		if err != nil {
			term.UIErr(stderr, "Cannot read the GPU kernel: "+term.ErrText(err))
			return 1
		}
		kernelSHA = info.SHA256
		source := filepath.Join(filepath.Dir(build), "source")
		moduleArgs := []string{"/bin/sh", filepath.Join(root, "images", "gpu", "build-nvidia-modules.sh"), source, o.driver, build}
		if o.driver == app.DefaultNvidiaDriver {
			moduleArgs = append(moduleArgs, defaultNvidiaSource)
		}
		if rc := app.RunTool(stdout, stderr, moduleArgs...); rc != 0 {
			term.UIErr(stderr, fmt.Sprintf("The NVIDIA module build failed (exit %d)", rc), again)
			return rc
		}
		volume := filepath.Join(root, "images", "gpu", "build-driver.sh")
		if rc := app.RunTool(stdout, stderr, "/usr/bin/env", "SCURO_VOLUME_BUILDER="+self, "/bin/sh", volume, kernel, o.driver); rc != 0 {
			term.UIErr(stderr, fmt.Sprintf("The driver volume build failed (exit %d)", rc), again)
			return rc
		}
		// An installed volume stays, also when an earlier signing key signed it.
		if !app.DriverInstalled(app.ReadDriverVolumes(helperipc.DefaultVolumesDir, gpuImageKeysDir), o.driver, kernelSHA) {
			term.UIErr(stderr, "The installed driver volume has no valid signature of a trusted key",
				"If no VM with an encrypted vault uses it, delete its folder in "+helperipc.DefaultVolumesDir+" and run the same command again")
			return 1
		}
		return 0
	}
	if reuse {
		if rc := driverFor(build); rc != 0 {
			return rc
		}
	} else if rc := buildKernel(kernelBuildOptions{kind: "gpu", install: true, reuse: !o.rebuild, prepare: driverFor}, stdout, stderr); rc != 0 {
		return rc
	}
	if current, err := store.Current("gpu"); err != nil || current.KernelSHA256 != kernelSHA {
		term.UIErr(stderr, "The selected GPU kernel changed during setup", "Run the same command again")
		return 1
	}
	if !o.policy {
		term.UIOK(stdout, "Set up the GPU kernel and driver volume")
		return 0
	}
	path, wrote, err := writeGPUPolicy()
	if err != nil {
		term.UIErr(stderr, "Cannot write the debian-gpu policy: "+term.ErrText(err))
		return 1
	}
	term.UIOK(stdout, "Set up the GPU kernel and driver volume")
	if wrote {
		term.UINote(stdout, "Wrote %s", path)
		return 0
	}
	term.UINote(stdout, "Kept the existing %s", path)
	if !namesImage(path) {
		term.UIWarn(stdout, "The kept debian-gpu policy does not name its image")
		term.UINote(stdout, `Add "name": "debian" to its "image" section, or give create -image debian`)
	}
	return 0
}

// namesImage reports whether the policy file at path names its image
// (image.name). A file written before setup wrote image.name boots the image
// named like the policy, debian-gpu, which is not installed.
func namesImage(path string) bool {
	p, err := policy.Load(path)
	return err != nil || p.Image.Name != ""
}

// oldKeyHint names the remedy for a signing key made before the hybrid
// signature format: such a key cannot sign anything.
func oldKeyHint(key, pub, dir, then string) string {
	return "A key made before the hybrid signature format cannot sign. Move " + key + " and " + pub + " out of " + dir + ". " + then
}

func checkGPUKernelKey(dir string) error {
	path := filepath.Join(dir, kernelKeyFile)
	pubPath := filepath.Join(dir, kernelPubFile)
	priv, err := loadSigningKey(path)
	if errors.Is(err, os.ErrNotExist) {
		if _, err := os.Lstat(pubPath); errors.Is(err, os.ErrNotExist) {
			_, _, err := checkKernelKeyTrust(nil)
			return err
		}
		return errors.New("the kernel public key exists without its private key")
	}
	if err != nil {
		return err
	}
	defer priv.Destroy()
	data, err := app.ReadSmallFile(pubPath, 16384)
	if errors.Is(err, os.ErrNotExist) {
		data = append(imagesig.MarshalPublic(priv.Public()), []byte("scope cpu gpu\n")...)
	} else if err != nil {
		return err
	}
	pub, err := imagesig.ParsePublic(data)
	if err != nil || pub.ID != priv.Public().ID || !pub.Allows("gpu") {
		return errors.New("the public key does not match the private key or cannot sign a GPU kernel")
	}
	_, _, err = checkKernelKeyTrust(data)
	return err
}

func validDriverVersion(v string) bool {
	if v == "" || strings.Trim(v, "0123456789.") != "" || strings.Contains(v, "..") {
		return false
	}
	return v[0] != '.' && v[len(v)-1] != '.'
}

// gpuPolicy is the debian-gpu policy: the Debian machine's policy with the
// GPU kernel, the card and driver volume picked by the host, and room for
// GPU work. images/debian/policy-gpu.json is the same policy.
func gpuPolicy(debian *policy.Policy) *policy.Policy {
	p := *debian
	p.Image.Name = debian.ImageName()
	p.Name = "debian-gpu"
	p.Resources.VCPUs = max(p.Resources.VCPUs, 4)
	p.Resources.MemoryMiB = max(p.Resources.MemoryMiB, 8192)
	p.Resources.VaultMiB = max(p.Resources.VaultMiB, 20480)
	p.Boot.Kernel = "gpu"
	p.GPU = policy.GPU{Mode: policy.GPUVFIO, Card: "auto", Driver: "auto"}
	return &p
}

// writeGPUPolicy writes debian-gpu.json to the user's policy directory from
// the installed debian policy. An existing file is kept.
func writeGPUPolicy() (path string, wrote bool, err error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", false, err
	}
	dir := filepath.Join(home, ".config", "scuro", "policies")
	path = filepath.Join(dir, "debian-gpu.json")
	if _, err := os.Stat(path); err == nil {
		return path, false, nil
	}
	src, err := app.FindPolicy("debian", app.PolicyDirs())
	if err != nil {
		return "", false, err
	}
	debian, err := policy.Load(src)
	if err != nil {
		return "", false, err
	}
	data, err := app.MarshalPolicy(gpuPolicy(debian))
	if err != nil {
		return "", false, err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", false, err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return "", false, err
	}
	_, werr := f.Write(data)
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	return path, werr == nil, werr
}
