package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"scuro/internal/app"
	"scuro/internal/arch"
	"scuro/internal/helper"
	"scuro/internal/helperipc"
	"scuro/internal/imagebuild"
	"scuro/internal/imagesig"
	"scuro/internal/kernelstore"
	"scuro/internal/ociimport"
	"scuro/internal/policy"
	"scuro/internal/term"
	"scuro/internal/trust"
	"scuro/internal/workload"
)

func importOCICmd(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	err := runImportOCI(args, stdin, stdout, stderr)
	switch {
	case errors.Is(err, flag.ErrHelp):
		return 2
	case err != nil:
		msg, hint := errHint(err)
		term.UIErr(stderr, msg, hint)
		return 1
	}
	return 0
}

type ociBuild struct {
	Root, Tree, Name, Kernel, Key string
	Agent                         string // the installed guest agent. Empty builds it in Root
	Helper                        string // the installed scuro-helper. Empty uses Root/bin
	Install                       bool
	Workload                      *workload.File
	Metadata                      map[string]ociimport.Entry
	Out, Err                      io.Writer
}

type ociImportOps struct {
	lookPath func(string) (string, error)
	build    func(ociBuild) error
	// installedAgent finds the guest agent that Scuro installed. Nil means the
	// one next to this program.
	installedAgent func() (string, error)
	// installedHelper finds the root-owned scuro-helper that Scuro installed.
	// Nil means the one next to this program.
	installedHelper func() (string, error)
	checkSigner     func(path, image string) error
}

// ociWorkspace is where import-oci unpacks and builds. In a Scuro source or
// release directory it is that directory. Anywhere else it is the user's state
// directory, and the guest agent is the installed one: a package ships no
// images/mkosi, and nothing in this command needs it.
type ociWorkspace struct {
	Root  string
	Agent string // empty in a source or release directory
	// Helper publishes the image with sudo. Empty in a source or release
	// directory, which builds its own. Otherwise the installed, root-owned one:
	// the state directory belongs to the user.
	Helper string
}

func ociWorkspaceFor(rootFlag string, ops ociImportOps) (ociWorkspace, error) {
	root, err := findSourceRoot(rootFlag)
	if err == nil {
		return ociWorkspace{Root: root}, nil
	}
	if rootFlag != "" {
		return ociWorkspace{}, err
	}
	find := ops.installedAgent
	if find == nil {
		find = installedGuestAgent
	}
	agent, aerr := find()
	if aerr != nil {
		return ociWorkspace{}, fmt.Errorf("the installed guest agent cannot be used: %w. Go to a Scuro source or release directory or pass -root DIR", aerr)
	}
	findHelper := ops.installedHelper
	if findHelper == nil {
		findHelper = installedHelper
	}
	helper, herr := findHelper()
	if herr != nil {
		return ociWorkspace{}, fmt.Errorf("the installed scuro-helper cannot be used: %w. Go to a Scuro source or release directory or pass -root DIR", herr)
	}
	if !filepath.IsAbs(helper) {
		return ociWorkspace{}, fmt.Errorf("the installed scuro-helper path %s is not absolute", helper)
	}
	state, serr := userStateDir()
	if serr != nil {
		return ociWorkspace{}, serr
	}
	return ociWorkspace{Root: state, Agent: agent, Helper: helper}, nil
}

// installedGuestAgent is the scuro-agent next to this program. It goes into the
// image as root's program, so only root may own it or write to it.
func installedGuestAgent() (string, error) { return installedProgram("scuro-agent") }

// installedHelper is the scuro-helper next to this program. It runs with sudo
// to publish the image, so only root may own it or write to it.
func installedHelper() (string, error) { return installedProgram("scuro-helper") }

// installedProgram is the program called name in the directory of this program,
// after links are followed. It must be owned and writable by root only.
func installedProgram(name string) (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	if exe, err = filepath.EvalSymlinks(exe); err != nil {
		return "", err
	}
	path := filepath.Join(filepath.Dir(exe), name)
	if err := trust.CheckProgram(path, 0); err != nil {
		return "", err
	}
	return path, nil
}

// userStateDir is the directory for what Scuro builds for one user.
func userStateDir() (string, error) {
	if d := os.Getenv("XDG_STATE_HOME"); d != "" && filepath.IsAbs(d) {
		return filepath.Join(d, "scuro"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".local", "state", "scuro"), nil
}

func runImportOCI(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	return runImportOCIWith(args, stdin, stdout, stderr, ociImportOps{lookPath: exec.LookPath, build: buildOCIImage})
}

func runImportOCIWith(args []string, stdin io.Reader, stdout, stderr io.Writer, ops ociImportOps) error {
	fs := flag.NewFlagSet("import-oci", flag.ContinueOnError)
	fs.Usage = func() { fmt.Fprint(stderr, usageOf("import-oci")); WriteFlags(stderr, fs) }
	fs.SetOutput(stderr)
	var (
		name          = fs.String("name", "", "name of the image and the VM (default: from the image's tag)")
		kernel        = fs.String("kernel", "", "explicit custom kernel (default: $SCURO_KERNEL, else the signed managed cpu kernel)")
		vcpus         = fs.Int("vcpus", 2, "policy size in CPUs")
		memory        = fs.Int("memory", 1024, "policy size in MiB")
		scratch       = fs.Int("scratch", 1024, "scratch disk in MiB for files the program writes")
		noInstall     = fs.Bool("no-install", false, "build only. Do not install or write a policy")
		noPolicy      = fs.Bool("no-policy", false, "do not write a starting policy")
		replacePolicy = fs.Bool("replace-policy", false, "replace the existing starting policy (default: keep it)")
		yes           = fs.Bool("y", false, "do not ask for confirmation")
		rootDir       = fs.String("root", "", "Scuro source or release directory to build in (default: the one in use, else the installed programs)")
		keyPath       = fs.String("key", filepath.Join(app.DefaultKeyDir(), keyFile), "signing key")
	)
	var writable listFlag
	fs.Var(&writable, "writable", "copy DIR to temporary scratch storage at each start. Programs cannot run from it. Repeat for each directory")
	var positional []string
	for {
		if err := fs.Parse(args); err != nil {
			return flag.ErrHelp
		}
		if fs.NArg() == 0 {
			break
		}
		positional = append(positional, fs.Arg(0))
		args = fs.Args()[1:]
	}
	if len(positional) != 1 {
		fs.Usage()
		return flag.ErrHelp
	}
	file := positional[0]

	lim := ociimport.DefaultLimits
	img, err := ociimport.Open(file, lim)
	if err != nil {
		// A text file is named for what it is. Anything else keeps the
		// archive error: the file may be a damaged archive.
		if kerr := inputKindError(file, "container"); kerr != nil {
			return kerr
		}
		return err
	}
	if img.Config.OS != "linux" || img.Config.Architecture != arch.Host() {
		return fmt.Errorf("the image is for %s/%s, and VMs on this host run linux/%s. Save the image for that platform", img.Config.OS, img.Config.Architecture, arch.Host())
	}
	imgName := *name
	if imgName == "" && len(img.Tags) > 0 {
		imgName = sanitizeName(img.Tags[0])
	}
	if !policy.ValidName(imgName) {
		return errors.New("no valid image/VM name. Use -name with 1-63 lowercase letters, digits or hyphens, starting with a letter")
	}
	// Validate every requested size before unpacking, building or installing,
	// even when no starting policy will be written.
	pol, err := app.PresetPolicy(imgName, "none", nil, nil, *vcpus, *memory, *scratch)
	if err != nil {
		return fmt.Errorf("import settings: %w", err)
	}
	if *replacePolicy && (*noInstall || *noPolicy) {
		return errors.New("-replace-policy needs policy creation. Remove -no-install and -no-policy")
	}
	polPath := filepath.Join(policyWriteDir(), imgName+".json")
	// Also account for policies earlier in the search path. Preserving the
	// effective policy avoids creating a shadowing default during re-import.
	if found, err := app.FindPolicy(imgName, app.PolicyDirs()); err == nil {
		polPath = found
	}
	plan, err := planOCIPolicy(polPath, pol, !*noInstall && !*noPolicy, *replacePolicy)
	if err != nil {
		return err
	}
	defer plan.close()

	if len(writable) > 0 {
		if err := workload.ValidateWritablePaths(writable); err != nil {
			return err
		}
		if *scratch == 0 {
			return errors.New("-writable requires a nonzero scratch size")
		}
		if plan.enabled && plan.preserve {
			existing, err := policy.Load(plan.path)
			if err != nil {
				return fmt.Errorf("writable paths need a valid existing policy: %w", err)
			}
			if existing.Resources.ScratchMiB == 0 {
				return fmt.Errorf("existing policy %s has no scratch disk. Enable scratch or use -replace-policy", plan.path)
			}
		}
	}
	ws, err := ociWorkspaceFor(*rootDir, ops)
	if err != nil {
		return err
	}
	root := ws.Root
	if ws.Helper != "" && !*noInstall {
		check := ops.checkSigner
		if check == nil {
			check = checkOCIImportSigner
		}
		if err := check(*keyPath, imgName); err != nil {
			return err
		}
	}
	if *kernel == "" {
		if k := os.Getenv("SCURO_KERNEL"); k != "" {
			*kernel = k
		} else {
			info, err := kernelstore.Default().Current("cpu")
			if err != nil {
				return fmt.Errorf("signed cpu kernel: %w", err)
			}
			*kernel = info.Path
		}
	}
	if st, err := os.Stat(*kernel); err != nil || !st.Mode().IsRegular() {
		return fmt.Errorf("kernel %s: not a file. Build one with scuro kernel build or pass -kernel", *kernel)
	}
	tools := []string{"mkfs.erofs", "veritysetup"}
	if !*noInstall {
		tools = append(tools, "sudo")
	}
	for _, tool := range tools {
		if _, err := ops.lookPath(tool); err != nil {
			return fmt.Errorf("%s not found. Install it first (see scuro help guide getting-started)", tool)
		}
	}

	term.UIRows(stdout, [2]string{"Digest", img.Digest}, [2]string{"Layers", fmt.Sprint(len(img.Layers))}, [2]string{"Tags", strings.Join(img.Tags, " ")})
	stage, err := os.MkdirTemp(filepath.Join(root, "build"), "oci-")
	if err != nil {
		if os.IsNotExist(err) {
			if err = os.MkdirAll(filepath.Join(root, "build"), 0o700); err == nil {
				stage, err = os.MkdirTemp(filepath.Join(root, "build"), "oci-")
			}
		}
		if err != nil {
			return err
		}
	}
	defer removeTree(stage)
	tree := filepath.Join(stage, "root")
	if err := os.Mkdir(tree, 0o755); err != nil {
		return err
	}
	uiProgress(stdout, "Unpacking the layers")
	busy := app.UIBusy("Unpacking %d %s", len(img.Layers), term.Plural(len(img.Layers), "layer", "layers"))
	st, err := img.Unpack(tree, lim)
	busy.Stop()
	if err != nil {
		return fmt.Errorf("unpacking: %w", err)
	}
	if err := st.MakeReadable(tree); err != nil {
		return err
	}
	w, notes, err := img.WorkloadWithOptions(tree, ociimport.WorkloadOptions{Metadata: st.Metadata, WritablePaths: writable})
	if err != nil {
		return err
	}
	// Everything below that came from the archive is printed through uiRows,
	// which makes it safe to show on a terminal.
	rows := [][2]string{{"Image", imgName}}
	if *noInstall {
		rows = append(rows, [2]string{"Output", "Build only. No install and no policy"})
	} else {
		rows = append(rows, [2]string{"Policy", plan.description()})
	}
	rows = append(rows,
		[2]string{"Files", fmt.Sprintf("%d, %s", st.Files, term.HumanBytes(uint64(st.Bytes)))},
		[2]string{"Directories", fmt.Sprint(st.Dirs)},
		[2]string{"Links", fmt.Sprint(st.Symlinks + st.Hardlinks)},
		[2]string{"Runs", strings.Join(w.Argv, " ")},
		[2]string{"User", fmt.Sprintf("%d:%d", w.UID, w.GID)},
		[2]string{"Directory", w.Dir})
	for _, p := range w.WritablePaths {
		rows = append(rows, [2]string{"Writable", p + " (copied to the scratch disk at each start, noexec)"})
	}
	fmt.Fprintln(stdout)
	uiProgress(stdout, "This import")
	term.UIRows(stdout, rows...)
	if st.SkippedSpecial > 0 {
		notes = append(notes, fmt.Sprintf("%d device files were skipped. The guest makes its own /dev", st.SkippedSpecial))
	}
	if st.DroppedSetuid > 0 {
		notes = append(notes, fmt.Sprintf("%d setuid or setgid bits were dropped", st.DroppedSetuid))
	}
	for _, n := range notes {
		term.UIWarn(stdout, "%s", n)
	}
	// These hold for every import, so they are notes and not warnings.
	term.UINote(stdout, "The files keep their UIDs and GIDs. The root filesystem is read-only. Each start copies the writable paths to the scratch disk again")
	term.UINote(stdout, "The image is not reproducible. Signing it states that the local key owner trusts this file")
	fmt.Fprintln(stdout)
	if !*yes {
		if !confirmYes(stdin, stdout, "Sign this as your image? Its contents are whatever the publisher shipped.") {
			term.UINote(stdout, "Cancelled. Nothing was installed")
			return nil
		}
	}

	if err := ops.build(ociBuild{Root: root, Agent: ws.Agent, Helper: ws.Helper, Tree: tree, Name: imgName, Kernel: *kernel, Key: *keyPath, Install: !*noInstall, Workload: w, Metadata: st.Metadata, Out: stdout, Err: stderr}); err != nil {
		return err
	}
	output := filepath.Join(root, "build", "images", imgName)
	if *noInstall {
		term.UIOK(stdout, "Built the signed image at %s", output)
		term.UINote(stdout, "The image is not installed. No policy was written")
		return nil
	}
	term.UIOK(stdout, "Installed the image %s", imgName)
	term.UIRows(stdout, [2]string{"Build output", output})
	if !plan.enabled {
		term.UINote(stdout, "No policy was written. Create a policy before this image runs")
		return nil
	}
	written, err := plan.publish()
	if err != nil {
		return fmt.Errorf("image %s is installed, but policy %s could not be written: %w", imgName, plan.path, err)
	}
	if written {
		term.UIOK(stdout, "Wrote the policy %s", plan.path)
		term.UINote(stdout, "The new policy has no network access")
	} else {
		term.UINote(stdout, "Kept the existing policy %s. Its permissions and resource settings stay in effect", plan.path)
	}
	effective, lookupErr := app.FindPolicy(imgName, app.PolicyDirs())
	if lookupErr != nil {
		return fmt.Errorf("image %s is installed, but no effective policy was found: %w", imgName, lookupErr)
	}
	if effective != plan.path {
		term.UIWarn(stdout, "%s comes first in the policy search path and will be used instead of %s", effective, plan.path)
	}
	return nil
}

// checkOCIImportSigner checks the same host trust store publication uses,
// before unpacking or assembling an image on a package install.
func checkOCIImportSigner(path, image string) error {
	priv, err := loadSigningKey(path)
	if err != nil {
		return fmt.Errorf("cannot use image signing key %s: %w. See scuro help guide import for signing-key setup", path, err)
	}
	defer priv.Destroy()
	keys, err := helper.LoadTrustedKeys(helperipc.DefaultImageKeysDir, true)
	if err != nil {
		return err
	}
	id := priv.Public().ID
	if trustedForImage(priv, keys, image) {
		return nil
	}
	return fmt.Errorf("signing key %s is not trusted for image %s. Check the default key with scuro image key-status -name %s or review this signer as root. See scuro help guide import", id, image, image)
}

func trustedForImage(priv *imagesig.PrivateKey, keys []imagesig.PublicKey, name string) bool {
	probe := []byte("Scuro image signer check")
	_, err := imagesig.Verify(keys, name, probe, imagesig.Sign(priv, name, probe))
	return err == nil
}

func buildOCIImage(req ociBuild) error {
	agentPath := req.Agent
	if agentPath == "" {
		agentPath = filepath.Join(req.Root, "bin", "scuro-agent")
	}
	if req.Agent != "" && req.Helper == "" {
		return errors.New("a build with the installed guest agent must also name the installed scuro-helper")
	}
	b := &imagebuild.Builder{
		Root:    req.Root,
		Helper:  req.Helper,
		Agent:   agentPath,
		RootTar: func(out io.Writer) error { return ociimport.WriteRootTar(req.Tree, req.Metadata, out) },
		Run:     imagebuild.ExecRunner{Out: req.Out, Err: req.Err},
		Install: req.Install,
		Log: imagebuild.Logger{
			Step: func(f string, a ...any) {
				fmt.Fprintf(req.Out, "\n%s %s\n", term.Paint(req.Out, term.AnsiBold, "==>"), fmt.Sprintf(f, a...))
			},
			Note: func(f string, a ...any) { term.UINote(req.Out, f, a...) },
			OK:   func(f string, a ...any) { term.UIOK(req.Out, f, a...) },
			Warn: func(f string, a ...any) { term.UIWarn(req.Err, f, a...) },
		},
		Sign: func(dir, imgName string) error {
			if _, err := os.Stat(req.Key); err != nil {
				if err := imageKeygen([]string{"-dir", filepath.Dir(req.Key)}, req.Out, req.Err); err != nil {
					return err
				}
			}
			return imageSign([]string{"-key", req.Key, "-name", imgName, "-dir", dir}, req.Out, req.Err)
		},
	}
	// Ownership and writable mounts require a matching agent and publisher.
	// The installed programs are already built.
	if req.Agent == "" {
		if err := b.PreparePrograms(); err != nil {
			return err
		}
	}
	af, err := os.Open(agentPath)
	if err != nil {
		return err
	}
	defer af.Close()
	if err := ociimport.PrepareTree(req.Tree, af, req.Workload); err != nil {
		return err
	}
	if err := b.Assemble(req.Tree, req.Name, req.Kernel); err != nil {
		return err
	}

	return nil
}

// removeTree deletes a staging tree whose directories may be read-only.
func removeTree(dir string) {
	filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err == nil && d.IsDir() {
			os.Chmod(p, 0o700)
		}
		return nil
	})
	os.RemoveAll(dir)
}
