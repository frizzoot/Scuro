package cli

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"scuro/internal/app"
	"scuro/internal/guestinstall"
	"scuro/internal/helperipc"
	"scuro/internal/imagebuild"
	"scuro/internal/term"
	"scuro/internal/trust"
)

func agentCmd(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	ui := guestinstall.UI{OK: term.UIOK, Note: term.UINote, Warn: term.UIWarn, Err: term.UIErr}
	if len(args) > 0 && args[0] == "edit-disk" {
		return editDiskCmd(args[1:], stdout, stderr)
	}
	// With a NAME and no -root, change an imported image; everything else is
	// the generic installer for a mounted root.
	if len(args) > 0 && (args[0] == "install" || args[0] == "remove") && !hasFlag(args[1:], "-root") && !hasFlag(args[1:], "-h") && !hasFlag(args[1:], "--help") {
		err := agentImage(args[0], args[1:], stdin, stdout, stderr)
		switch {
		case errors.Is(err, flag.ErrHelp):
			return 2
		case err != nil:
			term.UIErr(stderr, term.ErrText(err))
			return 1
		}
		return 0
	}
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		fmt.Fprint(stderr, usageOf("agent"))
		if len(args) > 0 {
			return 0
		}
		return 2
	}
	return guestinstall.CLI("scuro agent", true, args, stdout, stderr, ui)
}

func hasFlag(args []string, name string) bool {
	for _, a := range args {
		if a == name || strings.HasPrefix(a, name+"=") {
			return true
		}
	}
	return false
}

// editDiskCmd is what `scuro agent install NAME` runs through sudo: it mounts
// a disk file and installs or removes the agent in it. It runs as root, so it
// only does that, takes nothing from the disk, and the caller has checked that
// this program and the agent are root-owned.
func editDiskCmd(args []string, stdout, stderr io.Writer) int {
	if len(args) < 2 || (args[0] != "install" && args[0] != "remove") {
		fmt.Fprint(stderr, usageOf("agent edit-disk"))
		return 2
	}
	op, file := args[0], args[1]
	fs := flag.NewFlagSet("agent edit-disk "+op, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	agent := fs.String("agent", "", "")
	initName := fs.String("init", "", "")
	if err := fs.Parse(args[2:]); err != nil || fs.NArg() > 0 {
		fmt.Fprint(stderr, usageOf("agent edit-disk "+op))
		return 2
	}
	err := guestinstall.EditDisk(file, func(root string) error {
		if op == "remove" {
			_, err := guestinstall.Remove(root, false)
			return err
		}
		rep, err := guestinstall.Install(guestinstall.Options{Root: root, Agent: *agent, Init: guestinstall.Init(*initName)})
		if rep != nil {
			if rep.Target.OS != "" {
				term.UIOK(stdout, "Found %s", rep.Target.OS)
				term.UIRows(stdout, [2]string{"Init", string(rep.Target.Init)})
			}
			for _, n := range rep.Notes {
				term.UINote(stdout, "%s", n)
			}
			for _, w := range rep.Warnings {
				term.UIWarn(stdout, "%s", w)
			}
		}
		return err
	})
	if err != nil {
		term.UIErr(stderr, term.ErrText(err))
		return 1
	}
	return 0
}

func agentImage(op string, args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("agent "+op, flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, usageOf("agent "+op)); WriteFlags(stderr, fs) }
	var (
		agent     = fs.String("agent", "", "static scuro-agent program (default: the one next to scuro)")
		initName  = fs.String("init", "", "init system: systemd, openrc, runit, sysv or none (default: detected)")
		stage     = fs.String("stage", "/var/tmp", "directory for the working copy of the disk (private, mode 0600)")
		polPath   = fs.String("policy", "", "policy to update with the new disk hash (default: ~/.config/scuro/policies/NAME.json)")
		keyPath   = fs.String("key", filepath.Join(app.DefaultKeyDir(), keyFile), "signing key")
		yes       = fs.Bool("y", false, "do not ask for confirmation")
		positionl []string
	)
	for {
		if err := fs.Parse(args); err != nil {
			return err
		}
		if fs.NArg() == 0 {
			break
		}
		positionl = append(positionl, fs.Arg(0))
		args = fs.Args()[1:]
	}
	if len(positionl) != 1 {
		fs.Usage()
		return flag.ErrHelp
	}
	name := positionl[0]
	if !helperipc.ValidImageName(name) {
		return fmt.Errorf("%q is not a valid image name", name)
	}

	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if exe, err = filepath.EvalSymlinks(exe); err != nil {
		return err
	}
	// Root runs this program and the agent's installer, so neither may be
	// something a user could have swapped.
	if err := trust.CheckProgram(exe, 0); err != nil {
		return fmt.Errorf("%s is run as root for this and must be owned by root and not writable by others. Install Scuro as root, or from a package: %w", exe, err)
	}
	if op == "install" {
		if *agent == "" {
			*agent = filepath.Join(filepath.Dir(exe), "scuro-agent")
		}
		if *agent, err = filepath.Abs(*agent); err != nil {
			return err
		}
		if err := trust.CheckProgram(*agent, 0); err != nil {
			return fmt.Errorf("the agent %s goes into the VM as root. Only root may own it or write to it. Install Scuro as root, or pass -agent: %w", *agent, err)
		}
	}

	// The image as installed. The disk must still be the one that was signed,
	// so this never re-signs a changed file.
	dir := filepath.Join(app.DefaultImagesDir, name)
	data, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil {
		return fmt.Errorf("image %s: %w (list images with: scuro image ls)", name, err)
	}
	var m importManifest
	if err := json.Unmarshal(data, &m); err != nil {
		return fmt.Errorf("image %s: manifest: %w", name, err)
	}
	if m.Boot != "disk" || m.Disk.File != "disk.raw" {
		return fmt.Errorf("image %s is a Scuro image and already has the agent. Only imported disks (scuro import) need this", name)
	}
	if op == "remove" && m.Disk.Agent != "installed" {
		return fmt.Errorf("image %s has no agent installed", name)
	}
	disk := filepath.Join(dir, m.Disk.File)
	uiProgress(stdout, "Verifying the installed disk against its signed hash")
	if got, err := installedDiskSum(disk, stderr); err != nil {
		return err
	} else if got != m.Disk.SHA256 {
		return fmt.Errorf("the disk of %s does not match its manifest. It changed after signing, so Scuro does not touch it. Install it again with scuro import", name)
	}

	priv, err := loadSigningKey(*keyPath)
	if err != nil {
		return err
	}
	defer priv.Destroy()
	keyID := priv.Public().ID

	if !*yes {
		if !canPrompt(stdout) {
			return errors.New("this signs a changed disk with the local image key. Run it in a terminal to confirm, or add -y")
		}
		term.UINote(stdout, "The host kernel mounts the file system of the disk copy. Use this only for a disk from a source you trust: a damaged or hostile file system can attack the host kernel")
		verb := "Add the agent to"
		if op == "remove" {
			verb = "Remove the agent from"
		}
		if !confirmYes(stdin, stdout, fmt.Sprintf("%s image %s (%s) and sign the result with key %s? Your original disk is not changed.", verb, name, term.HumanBytes(m.Disk.Size), keyID)) {
			term.UINote(stdout, "Nothing was changed")
			return nil
		}
	}

	// A working copy the user owns; only the mount step needs root.
	if err := os.MkdirAll(*stage, 0o700); err != nil {
		return err
	}
	work := filepath.Join(*stage, ".scuro-agent-"+name+".raw")
	if err := createPrivate(work); err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("%s exists from an earlier run. Remove it and try again", work)
		}
		return err
	}
	defer os.Remove(work)
	run := func(argv ...string) error {
		return imagebuild.ExecRunner{Out: stdout, Err: stderr}.Run(imagebuild.Cmd{Argv: argv, Sudo: true})
	}
	uiProgress(stdout, "Copying the disk to %s. Space needed: %s", work, term.HumanBytes(m.Disk.Size))
	// The installed disk is readable by root only, so root makes the copy and hands it to the user.
	cp := imagebuild.Cmd{Argv: []string{"cp", "--sparse=always", "--no-preserve=all", "--", disk, work}, Sudo: true}
	busy := app.UIBusy("Copying the disk")
	err = (imagebuild.ExecRunner{Out: busy.Writer(stdout), Err: busy.Writer(stderr)}).Run(cp)
	busy.Stop()
	if err != nil {
		return err
	}
	edit := []string{exe, "agent", "edit-disk", op, work}
	if op == "install" {
		edit = append(edit, "-agent", *agent)
		if *initName != "" {
			edit = append(edit, "-init", *initName)
		}
	}
	uiProgress(stdout, "Changing the copy. Sudo may ask for a password")
	if err := run(edit...); err != nil {
		return err
	}
	fi, err := os.Stat(work)
	if err != nil {
		return err
	}
	uiProgress(stdout, "Reading %s to calculate its hash", term.HumanBytes(uint64(fi.Size())))
	sum, err := fileSumBusy(work)
	if err != nil {
		return err
	}
	state := map[string]string{"install": "installed", "remove": "none"}[op]
	release, text, sig, err := signDisk(priv, name, m.Release, uint64(fi.Size()), sum, m.Disk.Firmware, m.Disk.Bus, state)
	if err != nil {
		return err
	}
	uiProgress(stdout, "Installing release %d. Sudo may ask for a password", release)
	say := func(f string, a ...any) { term.UINote(stdout, f, a...) }
	if err := installDiskImage(run, say, name, work, sum, text, sig, release, true); err != nil {
		return err
	}
	if op == "install" {
		term.UIOK(stdout, "Added the Scuro agent to %s", name)
	} else {
		term.UIOK(stdout, "Removed the Scuro agent from %s", name)
	}
	term.UIRows(stdout, [2]string{"Release", fmt.Sprint(release)}, [2]string{"Key", keyID})

	file := updatePolicyDigest(*polPath, name, m.Disk.SHA256, sum, stdout, stderr)
	if file == "" {
		file = "FILE"
	}
	// A saved VM keeps the policy it was saved with: only policy apply
	// changes that.
	term.UIWarn(stderr, "Saved VMs of %s keep the old disk hash in their own policy, and a copy of the old disk once they ran", name)
	term.UINote(stderr, "For each one: scuro disk rm VM, then scuro policy apply VM %s", file)
	return nil
}

// updatePolicyDigest replaces the old disk hash in the VM's policy, the one
// import wrote, so the policy still matches the new image. A policy it cannot
// update is reported with the hash to put in. It returns the file it
// updated, or "".
func updatePolicyDigest(path, name, oldSum, newSum string, stdout, stderr io.Writer) string {
	if path == "" {
		path = filepath.Join(app.DefaultKeyDir(), "policies", name+".json")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		term.UIWarn(stderr, "No policy was updated. Set image.digests to sha256:%s in the policy of this image", newSum)
		return ""
	}
	old := `"sha256:` + oldSum + `"`
	if strings.Count(string(data), old) != 1 {
		term.UIWarn(stderr, "%s does not list the old disk hash exactly once. Set image.digests to sha256:%s manually", path, newSum)
		return ""
	}
	out := strings.Replace(string(data), old, `"sha256:`+newSum+`"`, 1)
	if err := os.WriteFile(path, []byte(out), 0o644); err != nil {
		term.UIWarn(stderr, "Cannot update %s: %v. Set image.digests to sha256:%s manually", path, err, newSum)
		return ""
	}
	term.UIOK(stdout, "Updated the disk hash in %s", path)
	return path
}
