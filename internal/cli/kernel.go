package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"scuro/internal/app"
	"scuro/internal/helperipc"
	"scuro/internal/imagesig"
	"scuro/internal/kernelstore"
	"scuro/internal/secret"
	"scuro/internal/term"
	"scuro/internal/trust"
)

var kernelUsage = usageOf("kernel")

// kernelReleasesURL is kernel.org's list of current releases.
var kernelReleasesURL = "https://www.kernel.org/releases.json"

// longtermKernels fetches the versions kernel.org lists as long-term.
func longtermKernels() ([]string, error) {
	c := &http.Client{Timeout: 20 * time.Second}
	resp, err := c.Get(kernelReleasesURL)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("kernel.org answered %s", resp.Status)
	}
	return parseLongterm(io.LimitReader(resp.Body, 1<<20))
}

func parseLongterm(r io.Reader) ([]string, error) {
	var doc struct {
		Releases []struct {
			Moniker string `json:"moniker"`
			Version string `json:"version"`
		} `json:"releases"`
	}
	if err := json.NewDecoder(r).Decode(&doc); err != nil {
		return nil, errors.New("kernel.org sent a release list that cannot be read")
	}
	var out []string
	for _, rel := range doc.Releases {
		if rel.Moniker == "longterm" && validKernelVersion(rel.Version) {
			out = append(out, rel.Version)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("kernel.org lists no long-term kernels")
	}
	sort.Slice(out, func(i, j int) bool { return app.VersionLess(out[i], out[j]) })
	return out, nil
}

// validKernelVersion accepts versions such as 6.18.60: digits and dots only.
func validKernelVersion(v string) bool {
	if v == "" || len(v) > 20 || v[0] == '.' {
		return false
	}
	for _, r := range v {
		if (r < '0' || r > '9') && r != '.' {
			return false
		}
	}
	parts := strings.Split(v, ".")
	if len(parts) < 2 || len(parts) > 3 {
		return false
	}
	for _, p := range parts {
		if p == "" || len(p) > 6 {
			return false
		}
	}
	return true
}

// series is the first two parts of a version: "6.18" for "6.18.60".
func series(v string) string {
	v, _, _ = strings.Cut(v, "-")
	p := strings.SplitN(v, ".", 3)
	if len(p) < 2 {
		return v
	}
	return p[0] + "." + p[1]
}

// kernelAdvice says, for one installed kernel, how it stands against the
// long-term list (sorted, oldest first): "" when it is the newest of its series.
func kernelAdvice(version string, longterm []string) string {
	newest := longterm[len(longterm)-1]
	for _, l := range longterm {
		if series(l) == series(version) {
			if app.VersionLess(version, l) {
				return "behind: " + l + " is the current " + series(l) + " release"
			}
			return ""
		}
	}
	return "its series (" + series(version) + ") is not a current long-term kernel. The newest is " + newest
}

func kernelCheck(stdout, stderr io.Writer) int {
	kernels := app.InstalledKernels(app.KernelStoreDir, os.Getenv("SCURO_KERNEL"))
	b := app.UIBusy("Asking kernel.org for the current long-term kernels")
	lts, err := longtermKernels()
	b.Stop()
	if err != nil {
		term.UIErr(stderr, "Could not read the kernel list from kernel.org: "+term.ErrText(err))
		return 1
	}
	behind, found := 0, 0
	for _, k := range kernels {
		if k.Error != "" {
			continue
		}
		found++
		if a := kernelAdvice(k.Version, lts); a != "" {
			behind++
			term.UIWarn(stdout, "The %s kernel %s is %s", k.Kind, k.Version, a)
		} else {
			term.UIOK(stdout, "The %s kernel %s is the current release of its series", k.Kind, k.Version)
		}
	}
	if found == 0 {
		term.UIErr(stderr, "No verified guest kernel is installed", "Install one: sudo scuro kernel install cpu < BUNDLE.tar")
		return 1
	}
	if behind > 0 {
		return 1
	}
	return 0
}

func kernelBuild(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("kernel build", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, kernelUsage) }
	install := fs.Bool("install", false, "trust your kernel key on this host and select the new kernel (asks for sudo)")
	if err := parseKernelFlags(fs, args, stdout, stderr); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() < 1 || fs.NArg() > 2 || !kernelstore.Kind(fs.Arg(0)) || (fs.NArg() == 2 && !validKernelVersion(fs.Arg(1))) {
		fmt.Fprint(stderr, kernelUsage)
		return 2
	}
	version := ""
	if fs.NArg() == 2 {
		version = fs.Arg(1)
	}
	rc := buildKernel(kernelBuildOptions{kind: fs.Arg(0), version: version, install: *install}, stdout, stderr)
	if rc == 0 && *install && fs.Arg(0) == "gpu" {
		term.UIWarn(stdout, "GPU VMs cannot start until the NVIDIA driver volume matches this kernel. Build it with: scuro gpu setup -keep-kernel")
	}
	return rc
}

// kernelBuildOptions says what buildKernel makes.
type kernelBuildOptions struct {
	kind    string // cpu or gpu
	version string // "": the newest release of the tested series
	install bool   // trust the local key and select the new kernel
	// reuse takes a finished build that an earlier, interrupted run left, if a
	// new build would be the same.
	reuse bool
	// prepare runs before the new kernel is selected, with the output folder of
	// its build. What depends on the kernel is then ready when VMs start to use
	// it. Without success, the selected kernel stays.
	prepare func(out string) int
}

// buildKernel builds a guest kernel from kernel.org source, signs it with the
// user's kernel key and, with install, trusts that key and selects the kernel.
func buildKernel(o kernelBuildOptions, stdout, stderr io.Writer) int {
	kind := o.kind
	if os.Geteuid() == 0 {
		term.UIErr(stderr, "Build the kernel as a normal user, not as root", "Run it without sudo. -install asks for sudo when it needs it")
		return 1
	}
	script := app.KernelBuildScript()
	if script == "" {
		term.UIErr(stderr, "The kernel build script is not installed", "Install Scuro again, or run this from a Scuro checkout")
		return 1
	}
	// Check the key and release number before a long build, not after it.
	keyDir := app.DefaultKeyDir()
	if keyDir == "" {
		term.UIErr(stderr, "Cannot find the home directory for the kernel signing key")
		return 1
	}
	work := app.KernelWorkDir()
	if err := os.MkdirAll(work, 0700); err != nil {
		term.UIErr(stderr, term.ErrText(err))
		return 1
	}
	lock, err := os.OpenFile(filepath.Join(work, ".kernel-build.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		term.UIErr(stderr, term.ErrText(err))
		return 1
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		term.UIErr(stderr, "Cannot lock the kernel build directory: "+term.ErrText(err), "Wait for the other build to finish and retry")
		return 1
	}
	priv, pub, made, err := ensureKernelKey(keyDir)
	if err != nil {
		var hints []string
		if strings.Contains(err.Error(), "privkey-v2") {
			hints = append(hints, oldKeyHint(kernelKeyFile, kernelPubFile, keyDir, "The next build makes a new key"))
		}
		term.UIErr(stderr, "Cannot prepare the kernel signing key: "+term.ErrText(err), hints...)
		return 1
	}
	defer priv.Destroy()
	if o.install {
		if _, _, err := checkKernelKeyTrust(pub); err != nil {
			reportKernelKeyTrustError(stderr, err)
			return 1
		}
	}
	if made {
		term.UIOK(stdout, "Made the kernel signing key %s", filepath.Join(keyDir, kernelKeyFile))
		term.UINote(stdout, "Back it up off this machine and never share it")
	}
	store := kernelstore.New(app.KernelStoreDir, app.KernelKeysDir)
	release, err := store.NextRelease(kind)
	if err != nil {
		term.UIErr(stderr, "Cannot read the kernel releases on this host: "+term.ErrText(err), "Inspect them with: scuro kernel ls -details")
		return 1
	}
	if o.install {
		// Trust the key now, while a person is at the terminal for the sudo
		// prompt. Only the final install step is left for after the build.
		if rc := trustKernelKey(pub, stdout, stderr); rc != 0 {
			return rc
		}
	}
	out := ""
	if o.reuse {
		out = finishedKernel(script, kind, store)
	}
	if out != "" {
		uiProgress(stdout, "Using the finished %s kernel build in %s", kind, out)
	} else {
		uiProgress(stdout, "Building the %s kernel (%s)", kind, kernelBuildTime)
		buildArgs := []string{"/bin/sh", script, kind}
		if o.version != "" {
			buildArgs = append(buildArgs, o.version)
		}
		started := time.Now()
		if rc := app.RunTool(stdout, stderr, buildArgs...); rc != 0 {
			term.UIErr(stderr, fmt.Sprintf("The %s kernel build failed (exit %d)", kind, rc), "Read the build log named above, fix the problem and run the same command again")
			return rc
		}
		if out, err = builtKernelDir(kind, started); err != nil {
			term.UIErr(stderr, "Cannot find the kernel that the build made: "+term.ErrText(err))
			return 1
		}
	}
	bundle := filepath.Join(app.KernelWorkDir(), "scuro-kernel-"+kind+".tar")
	if err := packKernelBundle(bundle, kind, out, release, priv); err != nil {
		term.UIErr(stderr, "Cannot sign the kernel bundle: "+term.ErrText(err))
		return 1
	}
	term.UIOK(stdout, "Signed the %s kernel", kind)
	term.UIRows(stdout, [2]string{"Release", fmt.Sprint(release)}, [2]string{"Bundle", bundle})
	if !o.install {
		return 0
	}
	if o.prepare != nil {
		if rc := o.prepare(out); rc != 0 {
			return rc
		}
	}
	self, err := os.Executable()
	if err != nil {
		term.UIErr(stderr, term.ErrText(err))
		return 1
	}
	if rc := app.RunTool(stdout, stderr, "sudo", self, "kernel", "install", kind, bundle); rc != 0 {
		term.UIErr(stderr, "The new "+kind+" kernel was not selected", "Select it without a new build: sudo scuro kernel install "+kind+" "+bundle)
		return rc
	}
	return 0
}

// finishedKernel is the output folder of the last finished build of kind, if it
// was never selected and a new build would be the same. "" means that a build is
// needed.
func finishedKernel(script, kind string, store *kernelstore.Store) string {
	out, err := builtKernelDir(kind, time.Time{})
	if err != nil {
		return ""
	}
	built, err := kernelstore.Inspect(kernelstore.BootImage(out))
	if err != nil {
		return ""
	}
	if selected, err := store.Current(kind); err == nil && selected.KernelSHA256 == built.SHA256 {
		return ""
	}
	if current, _, err := app.KernelIsCurrent(script, kind, out, false); err != nil || !current {
		return ""
	}
	return out
}

// kernelBuildTime is what to expect: 4 slow cores need under 5 minutes, and
// the download comes on top.
const kernelBuildTime = "about 2 to 10 minutes, plus the download"

const (
	kernelKeyFile = "kernel-signing.key"
	kernelPubFile = "kernel-signing.pub"
)

// builtKernelDir is the output directory of the build that just ran. The build
// script records it in out/latest-KIND when it succeeds, and this program holds
// the build lock, so a record older than the build is not this build's.
func builtKernelDir(kind string, started time.Time) (string, error) {
	record := filepath.Join(app.KernelWorkDir(), "out", "latest-"+kind)
	info, err := os.Stat(record)
	if err != nil {
		return "", err
	}
	if info.ModTime().Before(started.Add(-2 * time.Second)) {
		return "", errors.New("the build did not record its output directory")
	}
	data, err := app.ReadSmallFile(record, 4096)
	if err != nil {
		return "", err
	}
	dir := strings.TrimSpace(string(data))
	if !filepath.IsAbs(dir) {
		return "", errors.New("the build record does not name an absolute directory")
	}
	if _, err := os.Stat(kernelstore.BootImage(dir)); err != nil {
		return "", err
	}
	return dir, nil
}

// ensureKernelKey loads your kernel signing key, making it on first use. The
// public half carries the kernel kinds it may sign, ready for kernel-keys.
func ensureKernelKey(dir string) (priv *imagesig.PrivateKey, pub []byte, made bool, err error) {
	keyPath, pubPath := filepath.Join(dir, kernelKeyFile), filepath.Join(dir, kernelPubFile)
	if _, statErr := os.Stat(keyPath); errors.Is(statErr, os.ErrNotExist) {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, nil, false, err
		}
		if _, err := os.Lstat(pubPath); err == nil {
			// Another builder may have finished since our first stat.
			if _, err := os.Stat(keyPath); err != nil {
				return nil, nil, false, fmt.Errorf("restore the private key matching %s: %w", pubPath, err)
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, nil, false, err
		} else {
			_, privF, err := imagesig.Generate()
			if err != nil {
				return nil, nil, false, err
			}
			defer secret.Wipe(privF)
			err = publishLocalKey(keyPath, privF, 0o600)
			if err != nil && !errors.Is(err, os.ErrExist) {
				return nil, nil, false, err
			}
			made = err == nil
		}
	}
	priv, err = loadSigningKey(keyPath)
	if err != nil {
		return nil, nil, false, err
	}
	pub, err = app.ReadSmallFile(pubPath, 16384)
	if errors.Is(err, os.ErrNotExist) {
		pub = append(imagesig.MarshalPublic(priv.Public()), []byte("scope cpu gpu\n")...)
		err = publishLocalKey(pubPath, pub, 0o644)
		if errors.Is(err, os.ErrExist) {
			pub, err = app.ReadSmallFile(pubPath, 16384)
		}
	}
	if err != nil {
		priv.Destroy()
		return nil, nil, false, err
	}
	k, err := imagesig.ParsePublic(pub)
	if err != nil || k.ID != priv.Public().ID {
		priv.Destroy()
		return nil, nil, false, fmt.Errorf("%s does not match %s", pubPath, keyPath)
	}
	return priv, pub, made, nil
}

// Publish a complete key without replacing a key another build already uses.
func publishLocalKey(path string, data []byte, mode os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".scuro-key-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(data); err == nil {
		err = f.Chmod(mode)
	}
	if err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	return os.Link(f.Name(), path)
}

// packKernelBundle signs the build in out as bundle, replacing an older one.
func packKernelBundle(bundle, kind, out string, release uint64, priv *imagesig.PrivateKey) error {
	cert := ""
	if kind == "gpu" {
		cert = filepath.Join(out, "certs", "signing_key.x509")
	}
	f, err := os.CreateTemp(filepath.Dir(bundle), ".kernel-bundle-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	err = kernelstore.Pack(f, kind, kernelstore.BootImage(out), filepath.Join(out, ".config"), cert, release, priv)
	if err == nil {
		err = f.Chmod(0o644)
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp, bundle)
}

// checkKernelKeyTrust checks the host's trust entry for the current user.
// A nil public key means the user has no local key yet.
func checkKernelKeyTrust(pub []byte) (path string, trusted bool, err error) {
	u, err := user.Current()
	if err != nil {
		return "", false, err
	}
	dest := filepath.Join(app.KernelKeysDir, u.Username+".pub")
	have, err := app.ReadSmallFile(dest, 16384)
	if errors.Is(err, os.ErrNotExist) {
		return dest, false, nil
	}
	if err != nil {
		return dest, false, fmt.Errorf("cannot read the trusted kernel key %s: %w", dest, err)
	}
	if pub == nil {
		return dest, false, fmt.Errorf("%s holds a trusted kernel key but its local signing key is missing", dest)
	}
	if !bytes.Equal(have, pub) {
		return dest, false, fmt.Errorf("%s holds a different kernel key", dest)
	}
	if err := trust.CheckFile(dest, 0); err != nil {
		return dest, false, err
	}
	return dest, true, nil
}

func reportKernelKeyTrustError(stderr io.Writer, err error) {
	term.UIErr(stderr, term.ErrText(err), "Restore the matching signing key or ask the administrator to review the host's trusted kernel key")
}

// trustKernelKey installs the checked public key without replacing an entry.
func trustKernelKey(pub []byte, stdout, stderr io.Writer) int {
	dest, trusted, err := checkKernelKeyTrust(pub)
	if err != nil {
		reportKernelKeyTrustError(stderr, err)
		return 1
	}
	if trusted {
		return 0
	}
	if err := publishTrustedKey(dest, pub, stdout, stderr); err != nil {
		// A second build may have installed the same key first.
		if _, trusted, _ := checkKernelKeyTrust(pub); trusted {
			return 0
		}
		term.UIErr(stderr, "Could not trust the kernel key at "+dest+": "+term.ErrText(err))
		return 1
	}
	term.UIOK(stdout, "Trusted the kernel key as %s", dest)
	return 0
}

// publishTrustedKey creates a complete root-owned trust entry without
// replacing an entry that an administrator or another command installed.
func publishTrustedKey(path string, data []byte, stdout, stderr io.Writer) error {
	const install = `set -eu
dir=${1%/*}
mkdir -p -m 0755 -- "$dir"
stage=$(mktemp -- "$dir/.scuro-key.XXXXXXXX")
trap 'rm -f -- "$stage"' EXIT
cat > "$stage"
chmod 0644 "$stage"
ln -T -- "$stage" "$1"`
	cmd := exec.Command("sudo", "/bin/sh", "-c", install, "sh", path)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = bytes.NewReader(data), stdout, stderr
	return cmd.Run()
}

// staleImages counts installed images built with an older kernel than the
// newest one here, reusing the verified kernel metadata returned by OpImages.
func staleImages(images []helperipc.ImageInfo) int {
	kernels := app.InstalledKernels(app.KernelStoreDir, os.Getenv("SCURO_KERNEL"))
	targets := map[string]app.KernelInfo{}
	current := map[string]bool{}
	for _, k := range kernels {
		if k.Error == "" {
			if k.SHA256 != "" {
				current[k.SHA256] = true
			}
			if k.Kind == "cpu" || k.Kind == "gpu" {
				targets[k.Kind] = k
			}
		}
	}
	n := 0
	for _, im := range images {
		if im.Error != "" || im.Boot == "disk" || im.KernelSHA256 == "" || current[im.KernelSHA256] {
			continue
		}
		for kind, target := range targets {
			if strings.HasSuffix(im.Kernel, "-scuro-"+kind) && app.VersionLess(im.Kernel, target.Version) {
				n++
				break
			}
		}
	}
	return n
}

// sinceDays renders an age such as "today", "1 day" or "41 days".
func sinceDays(unix int64, now time.Time) string {
	d := int(now.Sub(time.Unix(unix, 0)).Hours() / 24)
	switch {
	case d <= 0:
		return "today"
	case d == 1:
		return "1 day"
	}
	return fmt.Sprintf("%d days", d)
}

func kernelCmd(args []string, stdout, stderr io.Writer) int {
	if len(args) >= 1 {
		switch args[0] {
		case "install", "verify":
			return kernelBundleCommand(args[0], args[1:], os.Stdin, stdout, stderr)
		case "refresh-signature":
			return kernelRefreshSignature(args[1:], stdout, stderr)
		case "pack":
			return kernelPack(args[1:], stdout, stderr)
		case "build":
			return kernelBuild(args[1:], stdout, stderr)
		}
	}
	if len(args) == 1 && args[0] == "check" {
		return kernelCheck(stdout, stderr)
	}
	args, asJSON := jsonFlag(args)
	if len(args) == 0 || args[0] != "ls" {
		fmt.Fprint(stderr, kernelUsage)
		return 2
	}
	fs := flag.NewFlagSet("kernel ls", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, kernelUsage) }
	details := fs.Bool("details", false, "show publisher identity, full hashes and paths")
	if err := parseKernelFlags(fs, args[1:], stdout, stderr); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprint(stderr, kernelUsage)
		return 2
	}
	kernels := app.InstalledKernels(app.KernelStoreDir, os.Getenv("SCURO_KERNEL"))
	images := app.ImageKernels(app.DefaultImagesDir, kernels)
	if asJSON {
		if images == nil {
			images = []app.ImageKernel{}
		}
		return writeJSONObject(stdout, stderr, map[string]any{"kernels": kernels, "images": images})
	}
	writeKernelStatusView(stdout, kernels, images, time.Now(), *details)
	return 0
}

func writeKernelStatusView(w io.Writer, kernels []app.KernelInfo, images []app.ImageKernel, now time.Time, details bool) {
	fmt.Fprintln(w, term.Paint(w, term.AnsiDim, fmt.Sprintf("%-24s  %-37s  %-8s  %s", "VERSION", "STATUS", "RELEASE", "KERNEL")))
	for _, k := range kernels {
		status := "Trusted publisher"
		release := fmt.Sprint(k.Release)
		if k.Label != "managed" {
			status = "Custom, publisher not authenticated"
			release = "-"
		}
		if k.Error != "" {
			status = "Verification failed. Review before use"
			if k.Error == "not found" {
				status = "Required kernel is missing"
				if k.Kind == "gpu" {
					status = "Not installed (optional)"
				}
				if k.Kind == "custom" {
					status = "Custom kernel file is missing"
				}
			}
			release = "-"
		}
		fmt.Fprintf(w, "%-24s  %-37s  %-8s  %s\n", app.Dash(term.Clean(k.Version)), status, release, app.KindLabel(k.Kind))
		if details {
			if k.Error != "" {
				fmt.Fprintf(w, "  Reason: %s\n", term.Clean(k.Error))
			}
			if k.KeyID != "" {
				fmt.Fprintf(w, "  Publisher key: %s\n", term.Clean(k.KeyID))
			}
			if k.SHA256 != "" {
				fmt.Fprintf(w, "  Kernel SHA-256: %s\n", k.SHA256)
			}
			fmt.Fprintf(w, "  File: %s\n", term.Clean(k.Path))
			if k.Built > 0 {
				fmt.Fprintf(w, "  Installed file age: %s\n", sinceDays(k.Built, now))
			}
		}
	}
	for _, k := range kernels {
		if k.Error == "not found" && k.Kind == "cpu" {
			doctorHint(w, "Build the required kernel: scuro kernel build -install cpu")
			break
		}
	}
	if len(images) > 0 {
		fmt.Fprintln(w)
		fmt.Fprintln(w, term.Paint(w, term.AnsiDim, fmt.Sprintf("%-22s  %-34s  %s", "KERNEL", "STATUS", "IMAGE")))
		for _, im := range images {
			status, style := "", ""
			switch im.State {
			case "current":
				status, style = "Current "+im.Kind+" kernel", term.AnsiGreen
			case "older":
				status, style = "Built with an older kernel", term.AnsiYellow
			case "different":
				status = "Another build of the kernel"
			case "own":
				status = "Imported disk, boots its own kernel"
			default:
				status = "Unknown"
			}
			fmt.Fprintf(w, "%-22s  %s  %s\n", app.Dash(term.Clean(im.Version)), term.Paint(w, style, fmt.Sprintf("%-34s", status)), term.Clean(im.Image))
		}
	}
}
