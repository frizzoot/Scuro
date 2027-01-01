package cli

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"scuro/internal/app"
	"scuro/internal/gpu"
	"scuro/internal/imagebuild"
	"scuro/internal/policy"
	"scuro/internal/term"
)

const buildUsage = `Usage: scuro build [flags] [NAME]

Build a signed, dm-verity guest image and install it for the helper. An image is
described by a spec (images/NAME/spec.json); every field is also a flag. Run with
no spec in a terminal and it asks for what is missing.

  NAME             build images/NAME/spec.json (or name a new image)
  -spec FILE       build from this spec file
  -name NAME       image name
  -kernel FILE     explicit custom kernel (default: $SCURO_KERNEL, else signed managed gpu with -nvidia, cpu without)
  -backend NAME    builder for an isolated builder VM, mkosi for source builds
  -compress MODE   EROFS compression: lz4 (default), zstd or none. Needs a verified kernel and host tool support.
  -release R       Debian release, e.g. trixie (default: the mkosi config)
  -snapshot DATE   package archive date, e.g. 20261103T182726Z (default: the mkosi config)
  -package PKG     also install this package from the snapshot (repeatable, adds to the spec)
  -repo COMPONENT  also use this archive component, e.g. non-free (repeatable)
  -nvidia VERSION  add NVIDIA user space, modules and GPU tools of that exact version
  -workload FILE   install FILE as /etc/scuro/workload.json
  -file SRC:DEST[:SHA256]
                   copy a program into the image, refusing a different checksum (repeatable)
  -tree DIR        copy DIR over the image root (repeatable)
  -login HOME      give the workload user this home and a login shell
  -no-install      stop after writing build/images/NAME
  -download-only   only download the Debian packages of the image, without sudo;
                   the next build uses them (images with a system, such as debian)
  -unpinned        use the live Debian archive; the image is NOT reproducible
                   (also SCURO_UNPINNED=1)
  -i               ask every question, with the current answers as defaults
  -y               ask nothing: use the spec and the defaults. Keeps an existing policy for the
                   image. Otherwise base, debian and workbench get the policy that Scuro has for
                   them, and another image gets a default one (4 cores, 8 GiB and the detected
                   GPU with an NVIDIA image; 2 cores, 1 GiB otherwise; no network access).
  -save            write the answers to images/NAME/spec.json
  -dry-run         check the inputs and show what would be built. Outside a source checkout
                   this uses the recipes and pinned versions installed with Scuro
  -json            print a JSON object with -dry-run or -list
  -list            list the recipes available for preview
  -root DIR        Scuro source or extracted release tree (default: found from the current directory)
  -key FILE        signing key (default ~/.config/scuro/image-signing.key; made if missing)

Policy (what the VM may do; written to ~/.config/scuro/policies/NAME.json after the build):
  -policy-from X   start from the policy X (an installed policy name or a file)
  -vcpus N         CPU cores (default 2, or 4 with a GPU)
  -memory MIB      memory (default 1024, or 8192 with a GPU)
  -scratch MIB     scratch disk size (encrypted inside the VM with a per-run key)
  -insecure-plain-scratch
                   INSECURE: do not encrypt the scratch disk
  -require-tpm     refuse to start the VM without a virtual TPM (measured boot)
  -insecure-no-tpm no virtual TPM: the boot is not measured and scuro attest cannot check it
  -gpu-card CARD   the GPU to pass through: auto, or a card's PCI address (auto
                   with -nvidia)
  -gpu-device ADDR one PCI function to pass through instead (repeatable)
  -allow-read HOST:PORT[,PORT]
                   Internet host the VM may read from: GET, HEAD and OPTIONS only;
                   HOST may be *.example.com (repeatable; nothing is allowed by default)
  -allow-full HOST:PORT[,PORT]
                   Internet host or CIDR the VM may fully connect to (repeatable)
  -route NAME:PORT other VM it may call (repeatable)
  -listen PORT:WHO[,WHO]
                   port it serves, to which VMs; 'host' means this machine (repeatable)
  -volume NAME[:MOUNT]
                   read-only data volume, mounted at /models (default) or /data (repeatable)
  -no-policy       do not ask about or write a policy

Flags override a spec's single values and add to its lists.
Source builds run in a Scuro source checkout, with mkosi on this host
(needs: make, go, mkosi, mkfs.erofs, veritysetup and sudo).
Portable recipes can also build with -backend builder (default on package
installs; needs: mkfs.erofs, veritysetup, sudo and the installed debian image).
`

type listFlag []string

func (l *listFlag) String() string { return strings.Join(*l, ",") }

func (l *listFlag) Set(v string) error { *l = append(*l, v); return nil }

func buildCmd(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	err := runBuild(args, stdin, stdout, stderr)
	switch {
	case errors.Is(err, flag.ErrHelp):
		return 2
	case err != nil:
		term.UIErr(stderr, term.ErrText(err))
		return 1
	}
	return 0
}

func runBuild(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	originalArgs := args
	fs := flag.NewFlagSet("build", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, buildUsage) }
	var (
		specFile                   = fs.String("spec", "", "")
		name                       = fs.String("name", "", "")
		kernel                     = fs.String("kernel", "", "")
		backend                    = fs.String("backend", "", "")
		compress                   = fs.String("compress", "lz4", "")
		release                    = fs.String("release", "", "")
		snapshot                   = fs.String("snapshot", "", "")
		nvidia                     = fs.String("nvidia", "", "")
		workload                   = fs.String("workload", "", "")
		login                      = fs.String("login", "", "")
		noInstall                  = fs.Bool("no-install", false, "")
		downloadOnly               = fs.Bool("download-only", false, "")
		unpinned                   = fs.Bool("unpinned", false, "")
		ask                        = fs.Bool("i", false, "")
		yes                        = fs.Bool("y", false, "")
		save                       = fs.Bool("save", false, "")
		dryRun                     = fs.Bool("dry-run", false, "")
		asJSON                     = fs.Bool("json", false, "")
		list                       = fs.Bool("list", false, "")
		rootDir                    = fs.String("root", "", "")
		keyPath                    = fs.String("key", filepath.Join(app.DefaultKeyDir(), keyFile), "")
		policyFrom                 = fs.String("policy-from", "", "")
		noPolicy                   = fs.Bool("no-policy", false, "")
		vcpus                      = fs.Int("vcpus", 0, "")
		memory                     = fs.Int("memory", 0, "")
		scratch                    = fs.Int("scratch", 0, "")
		plainScratch               = fs.Bool("insecure-plain-scratch", false, "")
		noTPM                      = fs.Bool("insecure-no-tpm", false, "")
		requireTPM                 = fs.Bool("require-tpm", false, "")
		pkgs, repos, files, trees  listFlag
		gpuDev, read, full, routes listFlag
		listens, volumes           listFlag
	)
	fs.Var(&pkgs, "package", "")
	fs.Var(&repos, "repo", "")
	fs.Var(&files, "file", "")
	fs.Var(&trees, "tree", "")
	fs.Var(&gpuDev, "gpu-device", "")
	gpuCard := fs.String("gpu-card", "", "")
	fs.Var(&read, "allow-read", "")
	fs.Var(&full, "allow-full", "")
	fs.Var(&routes, "route", "")
	fs.Var(&listens, "listen", "")
	fs.Var(&volumes, "volume", "")
	// Flags may come before or after the image name.
	var positional []string
	for {
		if err := fs.Parse(args); err != nil {
			return err
		}
		if fs.NArg() == 0 {
			break
		}
		positional = append(positional, fs.Arg(0))
		args = fs.Args()[1:]
	}
	if len(positional) > 1 {
		fmt.Fprint(stderr, buildUsage)
		return flag.ErrHelp
	}
	switch *compress {
	case "none", "lz4", "zstd":
	default:
		return errors.New("-compress must be none, lz4 or zstd")
	}
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	if *list {
		if len(positional) > 0 {
			return errors.New("-list does not take an image name")
		}
		for name := range set {
			if name != "list" && name != "json" && name != "root" {
				return errors.New("-list accepts only -json and -root")
			}
		}
		return listBuildRecipes(*rootDir, *asJSON, stdout, stderr)
	}
	switch *backend {
	case "", "mkosi":
	case "builder":
		if *save || *downloadOnly || *ask {
			return errors.New("-backend builder does not support -save, -download-only or -i")
		}
	default:
		return errors.New("-backend must be builder or mkosi")
	}
	if *asJSON && (!*dryRun || *save || *downloadOnly || *ask) {
		return errors.New("-json requires -dry-run without -save, -download-only or -i")
	}
	if set["gpu-card"] && set["gpu-device"] {
		return errors.New("choose either -gpu-card or -gpu-device")
	}
	if set["gpu-card"] && *gpuCard == "" {
		return errors.New("-gpu-card needs auto or a PCI address")
	}
	if err := refuseUnsupportedGPU(gpu.Sysfs("/sys"), append([]string{*gpuCard}, gpuDev...)...); err != nil {
		return err
	}

	root, err := findSourceRoot(*rootDir)
	// Outside a source tree, the recipes that were installed with Scuro let
	// portable recipes preview and build with the isolated builder VM.
	packaged := err != nil && *rootDir == "" && imagebuild.HasPackageDefaults(packageDir)
	if packaged {
		if *backend == "mkosi" {
			return errors.New("-backend mkosi needs a Scuro source or release tree")
		}
		if *save {
			return errors.New("-save needs a Scuro source checkout")
		}
		if *downloadOnly {
			return errors.New("-download-only needs a Scuro source checkout")
		}
		if *ask {
			return errors.New("-i needs a Scuro source checkout")
		}
		root = packageDir
	} else if err != nil {
		return err
	}

	// Start from a spec, if there is one.
	spec := &imagebuild.Spec{}
	path := *specFile
	if path == "" && len(positional) == 1 {
		if !imagebuild.ValidName(positional[0]) {
			return fmt.Errorf("invalid image name %q", positional[0])
		}
		cand := filepath.Join(root, "images", positional[0], "spec.json")
		if _, err := os.Stat(cand); err == nil {
			path = cand
		} else if packaged {
			return fmt.Errorf("this installation has no recipe for the image %s. It has these: %s. For an image of your own, use -name or -spec", positional[0], strings.Join(specNames(root), ", "))
		} else if !set["name"] {
			*name, set["name"] = positional[0], true
		}
	}
	if path != "" {
		if spec, err = imagebuild.LoadSpec(path); err != nil {
			return err
		}
	}
	// Flags override.
	if set["name"] {
		spec.Name = *name
	}
	if set["kernel"] {
		spec.Kernel = *kernel
	}
	if set["release"] {
		spec.Release = *release
	}
	if set["snapshot"] {
		spec.Snapshot = *snapshot
	}
	if set["nvidia"] {
		spec.NVIDIA = *nvidia
	}
	if set["workload"] {
		spec.Workload = *workload
	}
	if set["login"] {
		spec.LoginHome = *login
	}
	spec.Packages = append(spec.Packages, pkgs...)
	spec.Repos = append(spec.Repos, repos...)
	spec.Trees = append(spec.Trees, trees...)
	for _, f := range files {
		ff, err := parseFileFlag(f)
		if err != nil {
			return err
		}
		spec.Files = append(spec.Files, ff)
	}

	useBuilder := *backend == "builder" || (packaged && !*dryRun)
	interactive := !useBuilder && !packaged && !*asJSON && !*yes && isTerminal(stdin)
	missing := spec.Name == "" || spec.Kernel == ""
	asked := false
	// One reader for all questions: a second one would lose input the first buffered.
	pr := &prompter{in: bufio.NewReader(stdin), out: stdout}
	if interactive && (*ask || missing) {
		env := askEnv{root: root, installedDir: app.DefaultImagesDir}
		if err := askSpec(pr, spec, env, *ask); err != nil {
			return err
		}
		asked = true
	}
	if !useBuilder && !(packaged && !set["kernel"] && (spec.Kernel == "" || spec.Kernel == "cpu")) {
		spec.Kernel = chooseBuildKernel(spec.Kernel, spec.NVIDIA, os.Getenv("SCURO_KERNEL"), set["kernel"] || asked)
	}
	if *backend == "mkosi" && spec.System != nil {
		return errors.New("-backend mkosi does not build Debian machine images")
	}

	if spec.Name == "" {
		return errors.New("no image name. Give NAME or -name" + hintAsk(interactive))
	}
	if !useBuilder {
		if err := spec.Validate(); err != nil {
			return err
		}
	}

	b := newImageBuilder(root, *keyPath, stdout, stderr)
	b.Compression = *compress
	b.Unpinned = b.Unpinned || *unpinned
	b.Install = !*noInstall

	var portable *imagebuild.Resolved
	var builderReason string
	if useBuilder {
		if *dryRun {
			portable, err = b.ResolveBuilderPreview(*spec)
		} else {
			portable, err = b.ResolveBuilder(*spec)
		}
		if err != nil {
			return err
		}
		spec = &portable.Spec
	} else if packaged && *dryRun {
		if r, berr := b.ResolveBuilderPreview(*spec); berr == nil {
			portable = r
			spec = &portable.Spec
		} else {
			builderReason = berr.Error()
		}
	}

	if *downloadOnly {
		if err := b.DownloadSystem(spec); err != nil {
			return err
		}
		term.UIOK(stdout, "Downloaded the packages of %s", spec.Name)
		return nil
	}

	var ans policyAnswers
	var pol *policy.Policy
	var reusePolicy string
	if !*noPolicy {
		flagged := *policyFrom != "" || *vcpus > 0 || *memory > 0 || *scratch > 0 ||
			*plainScratch || *noTPM || *requireTPM || len(gpuDev)+len(*gpuCard)+len(read)+len(full)+len(routes)+len(listens)+len(volumes) > 0
		// A recipe of Scuro has a policy that fits it. None of them has a GPU.
		shipped := ""
		if len(positional) == 1 && !*ask && spec.NVIDIA == "" && path == filepath.Join(root, "images", positional[0], "spec.json") {
			shipped = filepath.Join(root, "images", positional[0], "policy.json")
			if _, err := os.Stat(shipped); err != nil {
				shipped = ""
			}
		}
		debian := shipped != "" && spec.System != nil && spec.Name == "debian"
		existing, _ := app.FindPolicy(spec.Name, app.PolicyDirs())
		switch {
		case (*asJSON || *yes || debian) && !flagged && existing != "":
			reusePolicy = existing
			if !*asJSON {
				term.UINote(stdout, "policy: using the existing %s", existing)
			}
		case flagged, *yes, debian:
			ans.active = true
			template := *policyFrom
			if template == "" {
				template = shipped
			}
			if template != "" {
				p, err := loadPolicyArg(template)
				if err != nil {
					return err
				}
				ans = answersFromPolicy(p)
			}
			if *vcpus > 0 {
				ans.VCPUs = *vcpus
			}
			if *memory > 0 {
				ans.Memory = *memory
			}
			if *scratch > 0 {
				ans.Scratch = *scratch
			}
			if *plainScratch {
				ans.ScratchEncryption = policy.ScratchEncryptOff
			}
			if *noTPM && *requireTPM {
				return errors.New("-insecure-no-tpm and -require-tpm contradict each other")
			}
			if *noTPM {
				ans.TPM = policy.TPMOff
			}
			if *requireTPM {
				ans.TPM = policy.TPMRequired
			}
			switch {
			case set["gpu-card"]:
				ans.GPUCard, ans.GPU = *gpuCard, nil
			case set["gpu-device"]:
				ans.GPUCard, ans.GPU = "", gpuDev
			}
			ans.Read = append(ans.Read, read...)
			ans.Full = append(ans.Full, full...)
			ans.Routes = append(ans.Routes, routes...)
			ans.Listen = append(ans.Listen, listens...)
			ans.Volumes = append(ans.Volumes, volumes...)
			if spec.NVIDIA != "" && len(ans.GPU) == 0 && ans.GPUCard == "" {
				if len(detectGPU(gpu.Sysfs("/sys"), "/sys")) == 0 {
					return errors.New("the image needs a GPU, and this host has no supported one. " + gpu.Needs + ". For a policy of another host, pass -gpu-card ADDR")
				}
				ans.GPUCard = policy.GPUCardAuto
			}
			ans.setDefaults(spec.NVIDIA != "")
		case interactive:
			if existing != "" && !*ask {
				term.UINote(stdout, "policy: using the existing %s", existing)
			} else {
				templates := knownPolicies(root)
				known := installedImages(app.DefaultImagesDir)
				for _, template := range templates {
					known = append(known, template.name)
				}
				ans = askPolicy(pr, spec.Name, spec, root, templates, detectGPU(gpu.Sysfs("/sys"), "/sys"), known)
				asked = true
			}
		}
		if ans.active {
			var err error
			if pol, err = makePolicy(spec.Name, ans); err != nil {
				return err
			}
		}
	}
	polPath := filepath.Join(policyWriteDir(), spec.Name+".json")

	resolved := portable
	if resolved == nil {
		resolved, err = b.Resolve(spec)
		if err != nil {
			return err
		}
	}
	if *asJSON {
		preview, err := makeBuildPreview(b, resolved, *keyPath, packaged, builderReason, pol, polPath, reusePolicy, *noPolicy)
		if err != nil {
			return err
		}
		return preview.write(stdout, stderr)
	}
	fmt.Fprintf(stdout, "\nThis build:\n%s\n", describeSpec(b.Root, spec))
	fmt.Fprintf(stdout, "  %-12s %s\n", "compression", compressionPreviewText(resolved, *compress))
	if portable != nil {
		term.UINote(stdout, "Isolated builder. Requested archive: %s", portable.BuilderSource)
		if portable.BuilderSecuritySource != "" {
			term.UINote(stdout, "Security updates: %s", portable.BuilderSecuritySource)
		}
		if portable.KernelProblem != "" {
			term.UIWarn(stdout, "%s", portable.KernelProblem)
		}
	}
	var polFlags []string
	if pol != nil {
		fmt.Fprintf(stdout, "\nPolicy, written to %s after the build:\n%s\n", polPath, describePolicy(pol))
		polFlags = equivalentPolicyFlags(ans)
	} else if !*noPolicy {
		fmt.Fprintf(stdout, "\nPolicy: none. No policy is written. A new VM needs a policy (scuro help guide policy).\n")
	}
	if set["backend"] {
		polFlags = append(polFlags, "-backend "+*backend)
	} else if portable != nil && !packaged {
		polFlags = append(polFlags, "-backend builder")
	}
	if set["compress"] {
		polFlags = append(polFlags, "-compress "+*compress)
	}
	command := equivalentCommand(spec, polFlags)
	if spec.System != nil {
		// System settings are spec-only. Keep the original spec selection and
		// policy arguments instead of printing a different image as flags.
		command = "scuro build"
		if !*yes {
			command += " -y"
		}
		for _, arg := range originalArgs {
			// -dry-run in any spelling, -dry-run=true too, is left out.
			if name, _, _ := strings.Cut(strings.TrimLeft(arg, "-"), "="); !strings.HasPrefix(arg, "-") || (name != "dry-run" && name != "json") {
				command += " " + shellQuote(arg)
			}
		}
	}
	fmt.Fprintf(stdout, "\nTo repeat it without questions:\n  %s\n\n", command)

	if *save || (asked && path == "" && interactive && !packaged) {
		dest := filepath.Join(root, "images", spec.Name, "spec.json")
		doSave := *save
		if !doSave {
			doSave = pr.yesNo(fmt.Sprintf("Save these answers as %s?", relTo(root, dest)), true)
		}
		if doSave {
			if err := saveSpec(dest, spec); err != nil {
				return err
			}
			term.UIOK(stdout, "saved %s", relTo(root, dest))
		}
	}
	if !*noInstall {
		warnVaultsOnImage(stderr, spec.Name)
	}
	if asked && !*dryRun {
		if !pr.yesNo("Build it now? (this asks for your sudo password and takes a few minutes)", true) {
			term.UINote(stdout, "Nothing was built")
			return nil
		}
	}
	if *dryRun {
		if portable != nil {
			term.UIOK(stdout, "Checked the portable recipe for %s", spec.Name)
		} else {
			term.UIOK(stdout, "Verified the build inputs of %s", spec.Name)
		}
		term.UINote(stdout, "Dry run. Nothing was built")
		return nil
	}
	if useBuilder {
		if err := runBuilderBuild(b, resolved, *keyPath, packaged, stdout, stderr); err != nil {
			return err
		}
	} else {
		if err := checkBuildTools(spec, root); err != nil {
			return err
		}
		if err := b.Build(spec); err != nil {
			return err
		}
	}
	if pol == nil {
		return nil
	}
	return writePolicy(pr, interactive, polPath, pol, stdout, stderr)
}

// newImageBuilder builds images in root, signs them with the key at keyPath and
// reports on stdout and stderr.
func newImageBuilder(root, keyPath string, stdout, stderr io.Writer) *imagebuild.Builder {
	return &imagebuild.Builder{
		Root:     root,
		Run:      imagebuild.ExecRunner{Out: stdout, Err: stderr},
		Unpinned: os.Getenv("SCURO_UNPINNED") != "",
		Install:  true,
		Log: imagebuild.Logger{
			Step: func(f string, a ...any) {
				fmt.Fprintf(stdout, "\n%s %s\n", term.Paint(stdout, term.AnsiBold, "==>"), fmt.Sprintf(f, a...))
			},
			Note: func(f string, a ...any) { term.UINote(stdout, f, a...) },
			OK:   func(f string, a ...any) { term.UIOK(stdout, f, a...) },
			Warn: func(f string, a ...any) { term.UIWarn(stderr, f, a...) },
		},
		Sign: func(dir, name string) error {
			if _, err := os.Stat(keyPath); err != nil {
				if err := imageKeygen([]string{"-dir", filepath.Dir(keyPath)}, stdout, stderr); err != nil {
					return err
				}
			}
			return imageSign([]string{"-key", keyPath, "-name", name, "-dir", dir}, stdout, stderr)
		},
	}
}

// writePolicy saves the policy, asking before it replaces one on a terminal.
func writePolicy(pr *prompter, interactive bool, path string, pol *policy.Policy, stdout, stderr io.Writer) error {
	if _, err := os.Stat(path); err == nil && interactive {
		if !pr.yesNo(path+" already exists. Replace it?", false) {
			term.UINote(stdout, "Kept the existing policy")
			return nil
		}
	}
	data, err := app.MarshalPolicy(pol)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		return err
	}
	term.UIOK(stdout, "Wrote the policy %s", path)
	if found, err := app.FindPolicy(pol.Name, app.PolicyDirs()); err == nil && found != path {
		term.UIWarn(stderr, "%s comes first in the policy search path and will be used instead", found)
	}
	return nil
}

// loadPolicyArg loads a policy given as a file path or as an installed policy name.
func loadPolicyArg(arg string) (*policy.Policy, error) {
	path := arg
	if !strings.Contains(arg, "/") && !strings.HasSuffix(arg, ".json") {
		found, err := app.FindPolicy(arg, app.PolicyDirs())
		if err != nil {
			return nil, err
		}
		path = found
	}
	return policy.Load(path)
}

func hintAsk(interactive bool) string {
	if interactive {
		return ""
	}
	return " (not a terminal, so nothing was asked)"
}

// checkBuildTools reports the first program that a build of s in root needs and
// the host does not have.
func checkBuildTools(s *imagebuild.Spec, root string) error {
	for _, tool := range requiredTools(s, imagebuild.PackagedRoot(root)) {
		if _, err := exec.LookPath(tool); err != nil {
			return fmt.Errorf("%s not found. Install it first (see scuro help guide getting-started)", tool)
		}
	}
	return nil
}

func requiredTools(s *imagebuild.Spec, prebuilt bool) []string {
	t := []string{"sudo", "mkfs.erofs", "veritysetup"}
	if !prebuilt {
		t = append(t, "make", "go")
	}
	if s.System != nil {
		t = append(t, "debootstrap")
	} else {
		t = append(t, "mkosi")
	}
	if s.NVIDIA != "" {
		t = append(t, "cc")
	}
	return t
}

// packageDir is where this installation keeps the recipes. Tests change it.
var packageDir = app.ShareDir()

// findSourceRoot finds a source or release tree: -root, else the nearest parent of
// the current directory that holds images/mkosi/mkosi.conf.
func findSourceRoot(given string) (string, error) {
	isRoot := func(d string) bool {
		_, err := os.Stat(filepath.Join(d, "images", "mkosi", "mkosi.conf"))
		return err == nil
	}
	if given != "" {
		abs, err := filepath.Abs(given)
		if err != nil {
			return "", err
		}
		if !isRoot(abs) {
			return "", fmt.Errorf("%s is not a Scuro source or release tree (no images/mkosi/mkosi.conf)", abs)
		}
		return abs, nil
	}
	d, err := os.Getwd()
	if err != nil {
		return "", err
	}
	for {
		if isRoot(d) {
			return d, nil
		}
		if p := filepath.Dir(d); p != d {
			d = p
			continue
		}
		return "", errors.New("No Scuro source or release tree found. Go to its folder or pass -root DIR")
	}
}

func parseFileFlag(v string) (imagebuild.File, error) {
	parts := strings.Split(v, ":")
	if len(parts) < 2 || len(parts) > 3 {
		return imagebuild.File{}, fmt.Errorf("-file %q: want SRC:DEST[:SHA256]", v)
	}
	f := imagebuild.File{Src: parts[0], Dest: parts[1]}
	if len(parts) == 3 {
		f.SHA256 = parts[2]
	}
	return f, nil
}

func isTerminal(r io.Reader) bool {
	f, ok := r.(*os.File)
	if !ok {
		return false
	}
	st, err := f.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0
}

func relTo(root, p string) string {
	if r, err := filepath.Rel(root, p); err == nil {
		return r
	}
	return p
}

// equivalentCommand is the flags-only form of a spec, so an interactive build
// can be repeated in a script.
func equivalentCommand(s *imagebuild.Spec, extra []string) string {
	c := []string{"scuro build", "-name " + s.Name, "-kernel " + s.Kernel}
	if s.Release != "" {
		c = append(c, "-release "+s.Release)
	}
	if s.Snapshot != "" {
		c = append(c, "-snapshot "+s.Snapshot)
	}
	for _, r := range s.Repos {
		c = append(c, "-repo "+r)
	}
	for _, p := range s.Packages {
		c = append(c, "-package "+p)
	}
	if s.NVIDIA != "" {
		c = append(c, "-nvidia "+s.NVIDIA)
	}
	if s.Workload != "" {
		c = append(c, "-workload "+s.Workload)
	}
	for _, f := range s.Files {
		x := "-file " + f.Src + ":" + f.Dest
		if f.SHA256 != "" {
			x += ":" + f.SHA256
		}
		c = append(c, x)
	}
	for _, t := range s.Trees {
		c = append(c, "-tree "+t)
	}
	if s.LoginHome != "" {
		c = append(c, "-login "+s.LoginHome)
	}
	c = append(c, extra...)
	return strings.Join(c, " \\\n    ")
}

// saveSpec writes a spec, using ~/ for paths under the home directory so the
// file works on another machine.
func saveSpec(dest string, s *imagebuild.Spec) error {
	c := *s
	if home, err := os.UserHomeDir(); err == nil {
		tilde := func(p string) string {
			if strings.HasPrefix(p, home+"/") {
				return "~" + p[len(home):]
			}
			return p
		}
		c.Kernel = tilde(c.Kernel)
		c.Files = append([]imagebuild.File(nil), c.Files...)
		for i := range c.Files {
			c.Files[i].Src = tilde(c.Files[i].Src)
		}
	}
	data, err := c.MarshalIndent()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		return err
	}
	return os.WriteFile(dest, data, 0o644)
}

// prompter asks questions on a terminal. End of input answers every question
// with its default.
type prompter struct {
	in  *bufio.Reader
	out io.Writer
	eof bool // input ended; questions take their defaults
}

func (p *prompter) line(q, def string) string {
	if def != "" {
		fmt.Fprintf(p.out, "%s [%s]: ", q, def)
	} else {
		fmt.Fprintf(p.out, "%s: ", q)
	}
	s, err := p.in.ReadString('\n')
	if err != nil {
		p.eof = true
	}
	s = strings.TrimSpace(s)
	if s == "" {
		return def
	}
	return s
}

func (p *prompter) yesNo(q string, def bool) bool {
	d := "Y/n"
	if !def {
		d = "y/N"
	}
	for {
		fmt.Fprintf(p.out, "%s [%s]: ", q, d)
		s, err := p.in.ReadString('\n')
		if err != nil {
			p.eof = true
		}
		switch strings.ToLower(strings.TrimSpace(s)) {
		case "":
			return def
		case "y", "yes":
			return true
		case "n", "no":
			return false
		}
		if err != nil {
			return def
		}
	}
}

// chooseBuildKernel keeps deliberate choices, while adding NVIDIA to a CPU
// template selects its compatible signed GPU default rather than failing later.
func chooseBuildKernel(kernel, nvidia, custom string, explicit bool) string {
	if kernel != "" && kernel != "cpu" && kernel != "gpu" {
		return kernel
	}
	if !explicit && custom != "" {
		return custom
	}
	if kernel == "" || !explicit && kernel == "cpu" && nvidia != "" {
		if nvidia != "" {
			return "gpu"
		}
		return "cpu"
	}
	return kernel
}
