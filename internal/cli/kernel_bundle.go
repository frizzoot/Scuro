package cli

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"

	"scuro/internal/app"
	"scuro/internal/kernelstore"
	"scuro/internal/term"
)

func kernelBundleCommand(op string, args []string, input io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("kernel "+op, flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, kernelUsage) }
	dir := fs.String("store", app.KernelStoreDir, "kernel store, a directory that belongs to root")
	keys := fs.String("keys", app.KernelKeysDir, "directory with the trusted keys of kernel publishers")
	asJSON := fs.Bool("json", false, "structured result")
	installed := fs.Bool("installed", false, "verify selected release instead of reading a bundle")
	dryRun := fs.Bool("dry-run", false, "preview installation without changing the kernel selection")
	details := fs.Bool("details", false, "show publisher identity, hashes and selected path")
	if err := parseKernelFlags(fs, args, stdout, stderr); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if (fs.NArg() != 1 && fs.NArg() != 2) || !kernelstore.Kind(fs.Arg(0)) {
		fmt.Fprint(stderr, kernelUsage)
		return 2
	}
	if *installed && (op != "verify" || fs.NArg() != 1) || *dryRun && op == "verify" {
		fmt.Fprint(stderr, kernelUsage)
		return 2
	}
	kind := fs.Arg(0)
	store := kernelstore.New(*dir, *keys)
	bundle := ""
	if fs.NArg() == 2 {
		bundle = fs.Arg(1)
	}
	if !*installed {
		if bundle != "" {
			file, err := os.OpenFile(bundle, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
			if err != nil {
				term.UIErr(stderr, "Cannot read the kernel bundle: "+term.ErrText(err))
				return 1
			}
			defer file.Close()
			st, err := file.Stat()
			if err != nil || !st.Mode().IsRegular() {
				term.UIErr(stderr, "The kernel bundle must be a regular file")
				return 1
			}
			input = file
		} else if isTerminal(input) {
			term.UIErr(stderr, "Choose a signed kernel release bundle", "Preview: scuro kernel install -dry-run "+kind+" BUNDLE.tar")
			return 2
		}
	}
	var plan *kernelstore.UpdatePlan
	var info *kernelstore.Info
	var err error
	if *dryRun {
		plan, err = store.Preview(kind, input)
		if plan != nil {
			info = plan.Kernel
		}
	} else if op == "install" {
		if os.Geteuid() != 0 {
			term.UIErr(stderr, "Kernel installation requires root", "Preview without sudo: scuro kernel install -dry-run "+kind+" BUNDLE.tar")
			return 1
		}
		info, err = store.Install(kind, input)
	} else if *installed {
		info, err = store.Current(kind)
	} else {
		var tmp string
		tmp, err = os.MkdirTemp("", "scuro-kernel-verify.")
		if err == nil {
			defer os.RemoveAll(tmp)
			err = kernelstore.Unpack(input, tmp)
			if err == nil {
				trusted, keyErr := store.Keys()
				if keyErr != nil {
					err = keyErr
				} else {
					info, err = kernelstore.Verify(tmp, kind, trusted)
				}
			}
		}
	}
	if err != nil {
		hint := "Show the selected kernel and its publisher: scuro kernel ls -details"
		if errors.Is(err, kernelstore.ErrNoPublisherKeys) {
			hint = "Build a kernel and trust your own key: scuro kernel build -install cpu"
		} else if strings.Contains(err.Error(), "publisher key") && strings.Contains(err.Error(), "pubkey-v2") {
			hint = "A key made before the hybrid signature format cannot verify kernels. Move it out of " + store.KeysDir
		}
		term.UIErr(stderr, term.ErrText(err), hint)
		return 1
	}
	if op == "verify" && !*installed {
		info.Path = ""
	} // a temporary extraction is not an installed generation
	impact := kernelImageImpact{}
	if plan != nil || op != "verify" && !*asJSON {
		impact = kernelImpact(info, app.DefaultImagesDir)
	}
	if *asJSON {
		result := map[string]any{"action": op, "kernel": info}
		if plan != nil {
			result["action"] = "preview"
			result["plan"] = plan
			result["impact"] = impact
		}
		return writeJSONObject(stdout, stderr, result)
	}
	if plan != nil {
		writeKernelPlan(stdout, plan)
	} else if op == "verify" {
		term.UIOK(stdout, "Verified the %s kernel", kind)
		kernelRows(stdout, info)
	} else {
		term.UIOK(stdout, "Selected the %s kernel", kind)
		kernelRows(stdout, info)
	}
	if *details {
		writeKernelReleaseDetails(stdout, info)
	}
	if plan != nil || op != "verify" {
		writeKernelImpact(stdout, impact)
	}
	if plan != nil {
		term.UINote(stdout, "Nothing was installed. An installation checks the signature and the release number again")
	} else if op == "verify" && !*installed {
		term.UINote(stdout, "A trusted signature identifies the publisher. It does not prove the kernel was boot-tested")
	}

	return 0
}

func kernelPack(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("kernel pack", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, kernelUsage) }
	key := fs.String("key", "", "existing private key of the publisher (this command does not make one)")
	release := fs.Uint64("release", 0, "release number, higher than each earlier release of this publisher")
	cert := fs.String("module-cert", "", "GPU build's public DER signing certificate")
	if err := parseKernelFlags(fs, args, stdout, stderr); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 3 || !kernelstore.Kind(fs.Arg(0)) || *release == 0 || *key == "" {
		fmt.Fprint(stderr, kernelUsage)
		return 2
	}
	if os.Geteuid() == 0 {
		term.UIErr(stderr, "Package a local kernel as its owner, not as root")
		return 1
	}
	private, err := loadSigningKey(*key)
	if err == nil {
		defer private.Destroy()
		err = kernelstore.Pack(stdout, fs.Arg(0), fs.Arg(1), fs.Arg(2), *cert, *release, private)
	}
	if err != nil {
		term.UIErr(stderr, term.ErrText(err))
		return 1
	}
	return 0
}

// kernelImageImpact is advisory local image metadata, not launch authorization.
type kernelImageImpact struct {
	Rebuild     []string `json:"rebuild"`
	Unknown     []string `json:"unknown"`
	Unavailable bool     `json:"unavailable,omitempty"`
}

func kernelImpact(info *kernelstore.Info, dir string) kernelImageImpact {
	impact := kernelImageImpact{Rebuild: []string{}, Unknown: []string{}}
	if _, err := os.ReadDir(dir); err != nil {
		impact.Unavailable = !errors.Is(err, os.ErrNotExist)
		return impact
	}
	for _, image := range app.ImageKernels(dir, nil) {
		if image.State == "unknown" {
			impact.Unknown = append(impact.Unknown, image.Image)
		}
		if strings.HasSuffix(image.Version, "-scuro-"+info.Kind) && image.SHA256 != info.KernelSHA256 {
			impact.Rebuild = append(impact.Rebuild, image.Image)
		}
	}
	return impact
}

func writeKernelImpact(w io.Writer, impact kernelImageImpact) {
	if len(impact.Rebuild) > 0 {
		term.UINote(w, "%d %s must be built again to use this kernel", len(impact.Rebuild), term.Plural(len(impact.Rebuild), "image", "images"))
	}
	if impact.Unavailable || len(impact.Unknown) > 0 {
		term.UINote(w, "Kernel information is missing for some images")
	}
	term.UINote(w, "New image builds and new VMs use this kernel. A VM with an encrypted vault keeps its old kernel until its vault is upgraded")
}

// kernelRows names a kernel release, one fact on each row.
func kernelRows(w io.Writer, info *kernelstore.Info) {
	term.UIRows(w, [2]string{"Version", info.Version}, [2]string{"Release", fmt.Sprint(info.Release)}, [2]string{"Publisher", term.Clean(info.KeyID)})
}

func writeKernelReleaseDetails(w io.Writer, info *kernelstore.Info) {
	rows := [][2]string{{"Kernel hash", info.KernelSHA256}, {"Manifest", info.Digest}}
	if len(info.EROFSZip) > 0 {
		rows = append(rows, [2]string{"EROFS compression", strings.Join(info.EROFSZip, ", ")})
	}
	for _, p := range info.Programs {
		rows = append(rows, [2]string{"Translation", p + " programs"})
	}
	if info.Path != "" {
		rows = append(rows, [2]string{"File", term.Clean(info.Path)})
	}
	term.UIRows(w, rows...)
}

func writeKernelPlan(w io.Writer, plan *kernelstore.UpdatePlan) {
	info := plan.Kernel
	switch plan.Action {
	case "unchanged":
		term.UIOK(w, "The %s kernel is already selected", info.Kind)
		kernelRows(w, info)
	case "update":
		term.UIOK(w, "Ready to update the %s kernel", info.Kind)
		term.UIRows(w, [2]string{"Version", info.Version}, [2]string{"Release", fmt.Sprintf("%d → %d", plan.PreviousRelease, info.Release)}, [2]string{"Publisher", info.KeyID})
	default:
		term.UIOK(w, "Ready to install the %s kernel", info.Kind)
		kernelRows(w, info)
	}
	if plan.PreviousVersion != "" && app.VersionLess(info.Version, plan.PreviousVersion) {
		term.UIWarn(w, "The Linux version is lower than the selected %s. Review the publisher's release notes before installing", plan.PreviousVersion)
	}
	if plan.PreviousError != "" {
		term.UIWarn(w, "The signature of the selected kernel cannot be verified. An installation replaces it with this verified release")
	}
}

func parseKernelFlags(fs *flag.FlagSet, args []string, stdout, stderr io.Writer) error {
	var output bytes.Buffer
	fs.SetOutput(&output)
	fs.Usage = func() { fmt.Fprint(&output, kernelUsage) }
	err := fs.Parse(args)
	if errors.Is(err, flag.ErrHelp) {
		io.Copy(stdout, &output)
	} else {
		io.Copy(stderr, &output)
	}
	return err
}
