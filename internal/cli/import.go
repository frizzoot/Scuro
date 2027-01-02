package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"unicode"

	"scuro/internal/app"
	"scuro/internal/digest"
	"scuro/internal/fit"
	"scuro/internal/gpu"
	"scuro/internal/imagebuild"
	"scuro/internal/importvm"
	"scuro/internal/policy"
	"scuro/internal/term"
	"scuro/internal/textsafe"
	"scuro/internal/vm"
)

func importCmd(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	err := vm.NoDisk()
	if err == nil {
		err = runImport(args, stdin, stdout, stderr)
	}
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

// sourceDiskPath makes a disk path from a description absolute. A relative
// path is relative to the description's directory (descDir; "" for a command
// line typed with -qemu, which is relative to the current directory), and only
// to it: a file of the same name elsewhere is never taken in its place. The
// error says where the disk was expected when it is not there.
func sourceDiskPath(p, descDir string) (string, error) {
	path := p
	if !filepath.IsAbs(p) && descDir != "" {
		path = filepath.Join(descDir, p)
	}
	path, err := filepath.Abs(path)
	if err != nil {
		return p, err
	}
	if _, err := os.Stat(path); err != nil {
		msg := fmt.Sprintf("the disk %s is not at %s", p, path)
		var pe *fs.PathError
		if !errors.Is(err, fs.ErrNotExist) && errors.As(err, &pe) {
			msg = fmt.Sprintf("the disk %s at %s cannot be read: %s", p, path, pe.Err)
		}
		return path, &app.HintError{Msg: msg, Hint: "To import another file, name it after the other arguments"}
	}
	return path, nil
}

// regularDisk refuses a disk that is missing or is not a regular file.
func regularDisk(path string) error {
	st, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("the disk: %w", err)
	}
	switch {
	case st.Mode()&os.ModeDevice != 0:
		return &app.HintError{
			Msg:  fmt.Sprintf("%s is a device, not a regular file", path),
			Hint: "Copy the device to a file first",
		}
	case !st.Mode().IsRegular():
		return fmt.Errorf("%s is not a regular file", path)
	}
	return nil
}

// importManifest mirrors the helper's Manifest for a disk image (see the note
// on manifest in image.go).
type importManifest struct {
	Version int    `json:"version"`
	Release uint64 `json:"release"`
	Tier    string `json:"tier"`
	Boot    string `json:"boot"`
	Disk    struct {
		File     string `json:"file"`
		Size     uint64 `json:"size"`
		SHA256   string `json:"sha256"`
		Firmware string `json:"firmware"`
		Bus      string `json:"bus"`
		Agent    string `json:"agent"`
	} `json:"disk"`
}

func runImport(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("import", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, usageOf("import")); WriteFlags(stderr, fs) }
	var (
		name       = fs.String("name", "", "name for the image and the VM (default: the source's name)")
		vcpus      = fs.Int("vcpus", 0, "virtual CPUs (default: from the source, else 2)")
		memory     = fs.Int("memory", 0, "memory in MiB (default: from the source, else 2048)")
		firmware   = fs.String("firmware", "", "firmware `TYPE`: bios or uefi (default: from the source, else bios)")
		bus        = fs.String("bus", "", "disk `BUS`: virtio, sata or nvme (default: from the source, else virtio)")
		format     = fs.String("format", "", "disk `FORMAT` when the source does not say: raw, qcow2, vmdk, vhdx or vdi")
		libvirt    = fs.String("libvirt", "", "libvirt domain description (an XML file)")
		qemuLine   = fs.String("qemu", "", "QEMU command `LINE`")
		qemuFile   = fs.String("qemu-file", "", "file that holds a QEMU command line")
		policyOut  = fs.String("policy-out", "", "where to write the policy (default: ~/.config/scuro/policies/NAME.json)")
		noPolicy   = fs.Bool("no-policy", false, "do not write a policy")
		stageDir   = fs.String("stage", "", "directory for the converted raw copy of a non-raw disk (private, mode 0600. Default: next to the disk)")
		keyPath    = fs.String("key", filepath.Join(app.DefaultKeyDir(), keyFile), "signing key")
		yes        = fs.Bool("y", false, "do not ask for confirmation")
		gpus       listFlag
		positional []string
	)
	fs.Var(&gpus, "gpu", "pass the PCI GPU at this `ADDRESS` through (repeatable). Needs gpu.vram_wipe off_insecure")
	// Flags may come before or after the disk.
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
		fs.Usage()
		return flag.ErrHelp
	}
	inputs := 0
	for _, s := range []string{*libvirt, *qemuLine, *qemuFile} {
		if s != "" {
			inputs++
		}
	}
	if inputs > 1 || (inputs == 0 && len(positional) == 0) {
		fs.Usage()
		return flag.ErrHelp
	}

	if err := refuseUnsupportedGPU(gpu.Sysfs("/sys"), gpus...); err != nil {
		return err
	}

	// 1. What the source says.
	src := &importvm.Source{}
	switch {
	case *libvirt != "":
		data, err := importvm.ReadDescription(*libvirt)
		if err != nil {
			return err
		}
		if src, err = importvm.ParseLibvirt(data); err != nil {
			return fmt.Errorf("%s: %w", *libvirt, err)
		}
	case *qemuLine != "" || *qemuFile != "":
		text := *qemuLine
		if *qemuFile != "" {
			data, err := importvm.ReadDescription(*qemuFile)
			if err != nil {
				return err
			}
			text = string(data)
		}
		words, err := importvm.SplitCommand(text)
		if err != nil {
			return err
		}
		if src, err = importvm.ParseQEMU(words); err != nil {
			return err
		}
	}
	// A disk named on the command line is relative to the current directory.
	named := ""
	if len(positional) == 1 {
		p, err := filepath.Abs(positional[0])
		if err != nil {
			return err
		}
		named = p
	}
	if named != "" {
		// Only a regular file is opened: a named pipe would block the read.
		if err := regularDisk(named); err != nil {
			return err
		}
	}
	if inputs == 0 {
		// A disk image is never a text file. A configuration file passed
		// as the disk is named for what it is, before any key lookup.
		if err := inputKindError(positional[0], "disk"); err != nil {
			return err
		}
		src.Disk = named
	} else {
		// A relative path in a description file is relative to that file's
		// directory: a copied launch script does not say where it ran.
		descDir := ""
		for _, f := range []string{*libvirt, *qemuFile} {
			if f != "" {
				abs, err := filepath.Abs(f)
				if err != nil {
					return err
				}
				descDir = filepath.Dir(abs)
			}
		}
		missing := map[string]error{}
		for i := range src.Disks {
			p, err := sourceDiskPath(src.Disks[i].Path, descDir)
			if err != nil {
				missing[p] = err
			}
			src.Disks[i].Path = p
		}
		if err := src.ChooseDisk(named); err != nil {
			return err
		}
		// A disk named on the command line was checked above. The disk
		// the description chooses must be where it says.
		if err := missing[src.Disk]; err != nil && named == "" {
			return err
		}
	}
	if src.Disk == "" {
		return errors.New("no disk to import")
	}
	diskPath := src.Disk
	if src.Why != "" {
		term.UINote(stdout, "boot disk %s (%s)", diskPath, src.Why)
	}
	if err := regularDisk(diskPath); err != nil {
		return err
	}

	// 2. Names and sizes.
	vmName := *name
	if vmName == "" {
		vmName = sanitizeName(src.Name)
	}
	if vmName == "" {
		vmName = sanitizeName(strings.TrimSuffix(filepath.Base(diskPath), filepath.Ext(diskPath)))
	}
	if !policy.ValidName(vmName) {
		return fmt.Errorf("%q is not a valid name: 1-63 chars of a-z, 0-9 and '-', starting with a letter (pass one with -name)", vmName)
	}
	pick := func(flagV, srcV, def int) int {
		switch {
		case flagV > 0:
			return flagV
		case srcV > 0:
			return srcV
		}
		return def
	}
	cpus, mem := pick(*vcpus, src.VCPUs, 2), pick(*memory, src.MemoryMiB, 2048)
	fw := firstNonEmpty(*firmware, src.Firmware, "bios")
	dbus := firstNonEmpty(*bus, src.Bus, "virtio")
	switch fw {
	case "bios", "uefi":
	default:
		return fmt.Errorf("-firmware: %q is not bios or uefi", fw)
	}
	switch dbus {
	case "virtio", "sata", "nvme":
	default:
		return fmt.Errorf("-bus: %q is not virtio, sata or nvme", dbus)
	}
	if st, err := os.Stat(filepath.Join(app.DefaultImagesDir, vmName)); err == nil && st.IsDir() {
		return fmt.Errorf("an image called %s is already installed (remove it with: scuro image rm %s, or pick another -name)", vmName, vmName)
	}

	// 3. The disk's format must be what it looks like.
	sniffed, err := importvm.SniffFormat(diskPath)
	if err != nil {
		return err
	}
	declared := firstNonEmpty(*format, src.Format, sniffed)
	if declared != sniffed {
		return fmt.Errorf("%s is declared %s but looks like %s. A wrong format label can make Scuro read another file on this host. Pass -format %s if the content is correct", diskPath, declared, sniffed, sniffed)
	}

	say := func(format string, a ...any) { term.UINote(stdout, format, a...) }
	for _, n := range src.Notes {
		term.UIWarn(stderr, "%s", n)
	}

	// The signing key and the confirmation come before any conversion, so a
	// missing key or terminal is found before a long wait, and the disk is not
	// read by another tool until the person has said to trust it.
	priv, err := loadSigningKey(*keyPath)
	if err != nil {
		return err
	}
	defer priv.Destroy()
	if !*yes {
		if !canPrompt(stdout) {
			return errors.New("importing signs this disk with the local image key. Run it in a terminal to confirm, or add -y")
		}
		if declared != importvm.FormatRaw &&
			!confirmYes(stdin, stdout, fmt.Sprintf("Convert %s with qemu-img? Only import disks you trust.", diskPath)) {
			term.UINote(stdout, "Nothing was imported")
			return nil
		}
	}

	// 4. A raw copy to hash and install.
	raw, cleanup := diskPath, func() {}
	if declared == importvm.FormatRaw {
		if st, err := os.Stat(diskPath); err == nil {
			if err := importFits(vmName, "", uint64(st.Size())); err != nil {
				return err
			}
		}
	} else {
		qi, err := exec.LookPath("qemu-img")
		if err != nil {
			return fmt.Errorf("%s is a %s disk, and converting it needs qemu-img, which is not installed (package qemu-utils on Debian and Ubuntu, qemu-img on Fedora and Arch)", diskPath, declared)
		}
		dir := *stageDir
		if dir == "" {
			dir = filepath.Dir(diskPath)
		}
		sandbox := importSandboxAvailable()
		switch {
		case !sandbox:
			term.UIWarn(stderr, "This kernel has no Landlock, so qemu-img runs without a file sandbox")
		case !importSandboxNet():
			term.UIWarn(stderr, "This kernel's Landlock confines files only, so qemu-img can still open TCP connections. Linux 6.7 and later confines both")
		}
		vsize, err := checkNoExternalRefs(qi, declared, diskPath, sandbox)
		if err != nil {
			return err
		}
		// The raw copy is made in dir and then installed once more into the
		// image store, so both need the disk's full size.
		if err := importFits(vmName, dir, uint64(vsize)); err != nil {
			return err
		}
		staged := filepath.Join(dir, ".scuro-import-"+vmName+".raw")
		if err := createPrivate(staged); err != nil {
			if errors.Is(err, os.ErrExist) {
				return fmt.Errorf("%s exists from an earlier import. Remove it and try again", staged)
			}
			return err
		}
		// convert -n needs a target at least as big as the disk (sparse, so no space used yet).
		if err := os.Truncate(staged, vsize); err != nil {
			os.Remove(staged)
			return err
		}
		say("converting the %s disk to raw (needs room for its full size in %s)", declared, dir)
		argv := limitArgv([]string{qi, "convert", "-n", "-f", declared, "-O", "raw", "--", diskPath, staged}, vsize+(1<<30), sandbox, []string{diskPath}, []string{staged})
		cmd := exec.Command(argv[0], argv[1:]...)
		busy := app.UIBusy("Converting the disk to raw")
		// qemu-img reports on the disk it reads, so its messages are cleaned
		// like any other text from outside.
		outW, errW := textsafe.NewWriter(busy.Writer(stdout)), textsafe.NewWriter(busy.Writer(stderr))
		cmd.Stdout, cmd.Stderr = outW, errW
		err = cmd.Run()
		outW.Flush()
		errW.Flush()
		busy.Stop()
		if err != nil {
			os.Remove(staged)
			return fmt.Errorf("qemu-img convert failed: %w", err)
		}
		raw, cleanup = staged, func() { os.Remove(staged) }
	}
	defer cleanup()

	fi, err := os.Stat(raw)
	if err != nil {
		return err
	}
	say("reading %s to hash it", term.HumanBytes(uint64(fi.Size())))
	sum, err := fileSumBusy(raw)
	if err != nil {
		return err
	}

	// 5. The signed manifest.
	release, manifestText, sig, err := signDisk(priv, vmName, 0, uint64(fi.Size()), sum, fw, dbus, "none")
	if err != nil {
		return err
	}
	keyID := priv.Public().ID

	// 6. The policy for it.
	pol, err := importPolicy(vmName, cpus, mem, sum, gpus)
	if err != nil {
		return err
	}
	polPath := *policyOut
	if polPath == "" {
		polPath = filepath.Join(app.DefaultKeyDir(), "policies", vmName+".json")
	}

	if !*yes {
		uiProgress(stdout, "This import")
		term.UIRows(stdout, [2]string{"Disk", diskPath}, [2]string{"Image", vmName}, [2]string{"Size", term.HumanBytes(uint64(fi.Size()))},
			[2]string{"Firmware", fw}, [2]string{"Bus", dbus}, [2]string{"CPUs", fmt.Sprint(cpus)}, [2]string{"Memory", fmt.Sprintf("%d MiB", mem)},
			[2]string{"SHA-256", sum})
		question := fmt.Sprintf("Sign it with your key %s and install it as an image?", keyID)
		if declared == importvm.FormatRaw {
			question += " Only import disks you trust."
		}
		if !confirmYes(stdin, stdout, question) {
			term.UINote(stdout, "Nothing was imported")
			return nil
		}
	}

	// 7. Install.
	run := func(argv ...string) error {
		return imagebuild.ExecRunner{Out: stdout, Err: stderr}.Run(imagebuild.Cmd{Argv: argv, Sudo: true})
	}
	say("installing into %s (sudo may ask for a password)", filepath.Join(app.DefaultImagesDir, vmName))
	if err := installDiskImage(run, say, vmName, raw, sum, manifestText, sig, release, false); err != nil {
		return err
	}
	term.UIOK(stdout, "Imported %s", vmName)
	term.UIRows(stdout, [2]string{"Release", strconv.FormatUint(release, 10)}, [2]string{"Key", keyID})

	// 8. The policy.
	if !*noPolicy {
		if _, err := os.Stat(polPath); err == nil {
			term.UIWarn(stderr, "%s already exists and was not changed. The new policy would allow only sha256:%s", polPath, sum)
		} else {
			data, err := app.MarshalPolicy(pol)
			if err != nil {
				return err
			}
			if err := os.MkdirAll(filepath.Dir(polPath), 0o755); err != nil {
				return err
			}
			if err := os.WriteFile(polPath, data, 0o644); err != nil {
				return err
			}
			term.UIOK(stdout, "Wrote the policy %s", polPath)
		}
	}
	term.UINote(stdout, "The VM has no Scuro agent and no network. A stop presses the power button")
	return nil
}

// importPolicy is the policy written for a fresh import. It pins the disk's
// hash, asks for no agent features, and keeps the VM's disk between runs.
func importPolicy(name string, vcpus, mem int, sum string, gpus []string) (*policy.Policy, error) {
	p := &policy.Policy{
		Version: policy.Version,
		Name:    name,
		Image:   policy.Image{MinTier: policy.TierFullVM, Digests: []string{"sha256:" + sum}},
		Resources: policy.Resources{
			VCPUs: vcpus, MemoryMiB: mem,
		},
		GPU: policy.GPU{Mode: policy.GPUNone},
	}
	if len(gpus) > 0 {
		// Without the agent nothing wipes the card, so the policy has to say
		// so out loud.
		p.GPU = policy.GPU{Mode: policy.GPUVFIO, Devices: gpus, VRAMWipe: policy.VRAMWipeOff}
	}
	data, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	return policy.Parse(data)
}

func sanitizeName(s string) string {
	var b strings.Builder
	dash := false
	for _, r := range strings.ToLower(s) {
		switch {
		case r < unicode.MaxASCII && (r >= 'a' && r <= 'z' || r >= '0' && r <= '9'):
			b.WriteRune(r)
			dash = false
		case b.Len() > 0 && !dash:
			b.WriteByte('-')
			dash = true
		}
	}
	out := strings.Trim(b.String(), "-")
	if out != "" && (out[0] < 'a' || out[0] > 'z') {
		out = "vm-" + out
	}
	if len(out) > 63 {
		out = strings.TrimRight(out[:63], "-")
	}
	return out
}

func firstNonEmpty(s ...string) string {
	for _, x := range s {
		if x != "" {
			return x
		}
	}
	return ""
}

// fileSumBusy is fileSum with an activity line: hashing a disk takes a while.
func fileSumBusy(path string) (string, error) {
	b := app.UIBusy("Hashing %s", filepath.Base(path))
	defer b.Stop()
	return digest.FileHex(path)
}

// diskCopySteps are the commands that put a disk under the images directory.
// The installed disk belongs to root and no other user may read it, because it
// holds the guest's data. The copy goes into an empty file made with mode 0600
// first: cp keeps the mode of a file that exists, so no byte is ever readable
// by others.
func diskCopySteps(raw, newDisk string) [][]string {
	return [][]string{
		{"install", "-o", "root", "-g", "root", "-m", "0600", "/dev/null", newDisk},
		{"cp", "--sparse=always", "--no-preserve=all", "--", raw, newDisk},
		{"chown", "root:root", newDisk},
		{"chmod", "0600", newDisk},
	}
}

// installedDiskSum hashes a disk installed under the images directory. The
// installed disk is readable by root only, because an imported disk holds the
// guest's data. A user falls back to sha256sum under sudo, and sudo asks for the
// password before any activity line starts, so the prompt stays visible.
func installedDiskSum(path string, stderr io.Writer) (string, error) {
	f, err := os.Open(path)
	if err == nil {
		f.Close()
		return fileSumBusy(path)
	}
	if !errors.Is(err, fs.ErrPermission) {
		return "", err
	}
	run := imagebuild.ExecRunner{Out: stderr, Err: stderr}
	// sudo -v can ask a user whose commands need no password.
	if exec.Command("sudo", "-n", "true").Run() != nil {
		if err := run.Run(imagebuild.Cmd{Argv: []string{"sudo", "-v"}}); err != nil {
			return "", fmt.Errorf("the installed disk is readable by root only and sudo failed: %w", err)
		}
	}
	b := app.UIBusy("Hashing %s", filepath.Base(path))
	defer b.Stop()
	var out bytes.Buffer
	if err := run.Run(imagebuild.Cmd{Argv: []string{"sha256sum", "--", path}, Sudo: true, Stdout: &out}); err != nil {
		return "", err
	}
	return parseSha256sum(out.String())
}

// parseSha256sum returns the hash from the output of sha256sum for one file.
func parseSha256sum(out string) (string, error) {
	f := strings.Fields(out)
	if len(f) == 0 || len(f[0]) != 64 || strings.Trim(f[0], "0123456789abcdef") != "" {
		return "", errors.New("sha256sum printed no hash for the installed disk")
	}
	return f[0], nil
}

// diskManifestText is the version 3 manifest of an imported disk image, as the
// helper reads it (internal/helper/disk.go).
func diskManifestText(release, size uint64, sum, firmware, bus, agent string) ([]byte, error) {
	var m importManifest
	m.Version, m.Release, m.Tier, m.Boot = manifestVersion, release, "fullvm", "disk"
	m.Disk.File, m.Disk.Size, m.Disk.SHA256 = "disk.raw", size, sum
	m.Disk.Firmware, m.Disk.Bus, m.Disk.Agent = firmware, bus, agent
	text, err := json.MarshalIndent(&m, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(text, '\n'), nil
}

// installDiskImage puts a disk image (raw file, its sha256, signed manifest)
// into the images directory as root, through run (sudo). The disk goes first
// and the manifest last, so a half-installed image is "not signed" and cannot
// start. With replace, an installed image of that name is overwritten (the
// agent installer does this after it changed the disk); VMs that are running
// have their own copies and are not affected, and the release number in the
// new manifest must be higher than the installed one (sign with nextRelease).
func installDiskImage(run func(argv ...string) error, say func(string, ...any), name, raw, sum string, manifest, sig []byte, release uint64, replace bool) error {
	dest := filepath.Join(app.DefaultImagesDir, name)
	if err := run("install", "-d", "-o", "root", "-g", "root", "-m", "0755", app.DefaultImagesDir, dest); err != nil {
		return err
	}
	fail := func(err error) error {
		if !replace {
			_ = run("rm", "-rf", "--one-file-system", dest)
		}
		return err
	}
	disk := filepath.Join(dest, "disk.raw")
	newDisk := disk + ".new"
	if replace {
		// The old manifest no longer describes the new disk: an unsigned
		// image cannot start, so nothing can boot a half-replaced one.
		if err := run("rm", "-f", "--", filepath.Join(dest, "manifest.sig")); err != nil {
			return err
		}
	}
	for _, step := range diskCopySteps(raw, newDisk) {
		if err := run(step...); err != nil {
			return fail(err)
		}
	}
	say("checking the installed copy")
	if got, err := installedDiskSum(newDisk, os.Stderr); err != nil || got != sum {
		if err == nil {
			err = errors.New("the installed copy does not match the disk that was read. The host may be low on disk space or memory")
		}
		_ = run("rm", "-f", "--", newDisk)
		return fail(err)
	}
	if err := run("mv", "-f", "--", newDisk, disk); err != nil {
		return fail(err)
	}
	tmp, err := os.MkdirTemp("", "scuro-import-")
	if err != nil {
		return fail(err)
	}
	defer os.RemoveAll(tmp)
	files := map[string][]byte{"manifest.json": manifest, "manifest.sig": sig, "release": []byte(fmt.Sprint(release) + "\n")}
	for n, b := range files {
		if err := os.WriteFile(filepath.Join(tmp, n), b, 0o644); err != nil {
			return fail(err)
		}
	}
	for _, n := range []string{"manifest.json", "manifest.sig"} {
		if err := run("install", "-o", "root", "-g", "root", "-m", "0644", filepath.Join(tmp, n), filepath.Join(dest, n)); err != nil {
			return fail(err)
		}
	}
	if err := run("install", "-d", "-o", "root", "-g", "root", "-m", "0755", defaultMinReleaseDir); err != nil {
		return err
	}
	return run("install", "-o", "root", "-g", "root", "-m", "0644", filepath.Join(tmp, "release"), filepath.Join(defaultMinReleaseDir, name))
}

// importFits refuses an import whose disk copies clearly do not fit: the image
// store needs the disk's size, and so does stageDir when a conversion makes a
// raw copy there first (stageDir "" for none).
func importFits(name, stageDir string, size uint64) error {
	n := fit.Need{Who: "the import of " + name, Disks: []fit.Disk{{Dir: app.DefaultImagesDir, Bytes: size, What: "the installed image"}}}
	if stageDir != "" {
		n.Disks = append(n.Disks, fit.Disk{Dir: stageDir, Bytes: size, What: "the raw copy while converting"})
	}
	if problems := fit.Current().Check(n); len(problems) > 0 {
		return fmt.Errorf("not enough room on this host: %s. Free some space or choose another directory for the raw copy with -stage", strings.Join(problems, "; "))
	}
	return nil
}
