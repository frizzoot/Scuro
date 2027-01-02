package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"scuro/internal/app"
	"scuro/internal/imagebuild"
	"scuro/internal/term"
	"scuro/internal/upgrade"
)

// upgradeExists is the exit status of scuro upgrade -check when a component
// is out of date.
const upgradeExists = 3

// upgradeOptions are the flags of scuro upgrade.
type upgradeOptions struct {
	check, json, offline, restart, yes bool
	noBackup                           bool
	only                               []upgrade.Component
	image                              string
	packages                           bool
	review                             string
	root, backupDir, recipientFile     string
}

// componentFlag is a repeatable -only COMPONENT.
type componentFlag []upgrade.Component

func (p *componentFlag) String() string { return "" }

func (p *componentFlag) Set(v string) error {
	if !slices.Contains(upgrade.Components, upgrade.Component(v)) {
		var names []string
		for _, n := range upgrade.Components {
			names = append(names, string(n))
		}
		return fmt.Errorf("the component must be one of %s", strings.Join(names, ", "))
	}
	*p = append(*p, upgrade.Component(v))
	return nil
}

func upgradeCmd(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	var o upgradeOptions
	fs := flag.NewFlagSet("upgrade", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.BoolVar(&o.check, "check", false, "List what is out of date and change nothing. Exit status 3 means that a component is out of date")
	fs.BoolVar(&o.json, "json", false, "With -check, print the plan as one JSON object")
	fs.BoolVar(&o.offline, "offline", false, "Do not ask kernel.org for newer Linux versions")
	fs.Var((*componentFlag)(&o.only), "only", "Upgrade only this `COMPONENT`: kernel, images, gpu or machines (repeatable)")
	fs.StringVar(&o.image, "image", "", "Upgrade only this `IMAGE`. An image from the isolated builder is built again")
	fs.BoolVar(&o.packages, "update-packages", false, "With -image, also take the packages from the newer archive of this Scuro")
	fs.StringVar(&o.review, "review", "", "With -image, build only if nothing has changed since the review. `DIGEST` is the value that -check -json printed")
	fs.BoolVar(&o.restart, "restart", false, "Also restart the running VMs that use old versions")
	fs.StringVar(&o.root, "root", "", "Scuro directory with the build files of images (default: found from the current directory). With -image, its build file replaces a saved recipe")
	fs.StringVar(&o.backupDir, "backup-dir", "", "Back up each encrypted vault to this `DIR` before its upgrade")
	fs.StringVar(&o.recipientFile, "recipient-file", "", "Encrypt the backups for the public key in this `FILE`")
	fs.BoolVar(&o.noBackup, "no-backup", false, "Upgrade encrypted vaults without a backup")
	fs.BoolVar(&o.yes, "y", false, "Do not ask before the upgrade")
	help := func(w io.Writer) {
		fmt.Fprint(w, usageOf("upgrade"))
		WriteFlags(w, fs)
	}
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		if errors.Is(err, flag.ErrHelp) {
			help(stdout)
			return 0
		}
		if err != nil {
			term.UIErr(stderr, term.ErrText(err))
		}
		help(stderr)
		return 2
	}
	// An empty name, such as an unset variable of a script, must not upgrade everything or skip the review.
	if flagGiven(fs, "image") && o.image == "" {
		term.UIErr(stderr, "-image needs the name of an image")
		return 2
	}
	if flagGiven(fs, "review") && o.review == "" {
		term.UIErr(stderr, "-review needs the digest that scuro upgrade -check -json printed")
		return 2
	}
	if why := o.conflict(); why != "" {
		term.UIErr(stderr, why)
		return 2
	}
	return (&upgrader{o: o, in: stdin, out: stdout, err: stderr, work: &hostWork{}, uid: os.Geteuid(), asks: !o.yes && canPrompt(stdout)}).main()
}

// main reads the host, and then checks or upgrades it.
func (u *upgrader) main() int {
	if u.uid == 0 {
		term.UIErr(u.err, "Run scuro upgrade as the user who owns the VMs, not as root", "Run it without sudo. It asks for sudo when it needs it")
		return 1
	}
	if err := u.findRoot(); err != nil {
		term.UIErr(u.err, term.ErrText(err))
		return 1
	}
	if err := u.read(); err != nil {
		u.unreadable(err)
		return 1
	}
	if err := u.chosen(); err != nil {
		term.UIErr(u.err, term.ErrText(err))
		return 1
	}
	if u.o.check {
		return u.check()
	}
	return u.run()
}

// conflict says which flags do not go together, or "".
func (o upgradeOptions) conflict() string {
	switch {
	case o.json && !o.check:
		return "-json needs -check"
	case o.image != "" && (len(o.only) > 0 || o.restart || o.noBackup || o.backupDir != "" || o.recipientFile != ""):
		return "-image upgrades one image and no VM. It does not go with -only, -restart or the backup options"
	case o.packages && o.image == "":
		return "-update-packages needs -image"
	case o.review != "" && (o.image == "" || o.check):
		return "-review needs -image, and does not go with -check"
	case o.noBackup && (o.backupDir != "" || o.recipientFile != ""):
		return "Choose either -no-backup or -backup-dir with -recipient-file"
	case (o.backupDir == "") != (o.recipientFile == ""):
		return "-backup-dir and -recipient-file go together"
	}
	return ""
}

// upgrader is one run of scuro upgrade.
type upgrader struct {
	o        upgradeOptions
	in       io.Reader
	out, err io.Writer
	work     upgradeWork
	uid      int
	asks     bool // a person can answer a question

	root  string            // Scuro directory that builds images, or ""
	specs map[string]string // image name to its build file in root
	facts *app.UpgradeFacts
	plan  upgrade.Plan
	done  [][2]string // components that this run upgraded

	rebuilds    *imageRebuilds         // nil: no image can be built again
	rebuildsErr error                  // why that is not known
	portable    map[string]rebuildPlan // by image
	// substitute is the build file that -root chose for the image of -image, in
	// place of the recipe of the isolated builder.
	substitute string
}

// findRoot looks for the directory that builds images. Without one, images can
// still come from the Scuro package.
func (u *upgrader) findRoot() error {
	root, err := findSourceRoot(u.o.root)
	if err != nil {
		if u.o.root != "" {
			return err
		}
		return nil
	}
	u.root, u.specs = root, map[string]string{}
	paths, _ := filepath.Glob(filepath.Join(root, "images", "*", "spec.json"))
	for _, path := range paths {
		if s, err := imagebuild.LoadSpec(path); err == nil && s.Name != "" {
			u.specs[s.Name] = path
		}
	}
	return nil
}

// deps says where the facts of this host come from.
func (u *upgrader) deps(offline bool) app.UpgradeDeps {
	d := app.UpgradeDeps{Be: app.DaemonCall, Offline: offline, Rebuild: u.rebuild, Source: u.root != "", ReleaseDirs: []string{app.PackageReleaseDir}}
	for name := range u.specs {
		d.Specs = append(d.Specs, name)
	}
	if u.root != "" && imagebuild.PackagedRoot(u.root) {
		d.ReleaseDirs = append(d.ReleaseDirs, filepath.Join(u.root, "release"))
	}
	return d
}

// read reads the facts of the host and makes the plan.
func (u *upgrader) read() error {
	busy := app.UIBusy("Comparing the installed versions")
	if u.rebuilds == nil {
		var err error
		if u.rebuilds, err = readImageRebuilds(packageDir); err != nil && u.o.image != "" {
			busy.Stop()
			return err
		}
		u.rebuildsErr = err
	}
	facts, err := u.work.facts(u.deps(u.o.offline))
	busy.Stop()
	if err != nil {
		return err
	}
	u.facts, u.plan = facts, upgrade.Make(facts.Facts, upgrade.Options{Only: u.o.only, Restart: u.o.restart, Image: u.o.image})
	return nil
}

// chosen checks the image of -image.
func (u *upgrader) chosen() error {
	if u.o.image == "" {
		return nil
	}
	i, ok := u.plan.Find(upgrade.Images, u.o.image)
	if !ok {
		return fmt.Errorf("there is no image %s on this host", u.o.image)
	}
	if flag := map[bool]string{true: "-update-packages", false: "-review"}[u.o.packages]; u.o.packages || u.o.review != "" {
		if u.substitute != "" {
			return fmt.Errorf("%s is for the saved recipe, but -root chooses the build file %s. Use only one of them", flag, u.substitute)
		}
		if i.Rebuild == nil {
			return fmt.Errorf("%s is for an image that the isolated builder made. The image %s is not one of them", flag, i.Name)
		}
	}
	return nil
}

// unreadable reports that the state of the host could not be read.
func (u *upgrader) unreadable(err error) {
	if down := new(app.DaemonDown); errors.As(err, &down) {
		app.DaemonUnreachable(u.err, down.Err)
		return
	}
	term.UIErr(u.err, "Cannot read the state of this host: "+term.ErrText(err))
}

// check prints the plan and changes nothing.
func (u *upgrader) check() int {
	outdated := u.plan.Outdated()
	if u.o.json {
		items := make([]app.UpgradeItem, 0, len(u.plan.Items))
		for _, i := range u.plan.Items {
			if r := i.Rebuild; r != nil {
				r.UsedBy = u.usedBy(i.Name, "")
			}
			items = append(items, app.UpgradeItem{Item: i, Ready: i.Ready()})
		}
		if rc := writeJSONObject(u.out, u.err, map[string]any{
			"up_to_date": outdated == 0 && !u.notCompared(), "outdated": outdated, "unknown": u.plan.Unknown(), "ready": len(u.plan.Ready()), "offline": u.o.offline, "items": items,
		}); rc != 0 {
			return rc
		}
	} else {
		u.show()
		if i, ok := u.plan.Find(upgrade.Images, u.o.image); ok && i.Ready() && isPortable(i) {
			u.showRebuild(i)
		}
		u.showSubstitute()
		if outdated == 0 {
			u.upToDate()
		} else {
			term.UIWarn(u.out, "%d %s out of date", outdated, term.Plural(outdated, "component is", "components are"))
		}
		if u.o.offline {
			term.UINote(u.out, "kernel.org was not asked for newer Linux versions")
		}
	}
	switch {
	case outdated > 0:
		return upgradeExists
	case u.notCompared():
		return 1
	}
	return 0
}

// notCompared reports whether the image of -image could not be compared, so
// that the command has no answer. The list has the reason.
func (u *upgrader) notCompared() bool {
	i, ok := u.plan.Find(upgrade.Images, u.o.image)
	return ok && i.State == upgrade.Unknown
}

// upToDate ends a run without a step. An image is current with an old package
// archive, so that needs a word.
func (u *upgrader) upToDate() {
	if u.o.image == "" {
		if n := u.plan.Unknown(); n > 0 {
			term.UIWarn(u.out, "No component is out of date, but %d %s not compared", n, term.Plural(n, "component was", "components were"))
			return
		}
		term.UIOK(u.out, "Everything is up to date")
		return
	}
	if u.notCompared() {
		term.UIErr(u.err, "The image "+u.o.image+" cannot be compared with this Scuro. Nothing was changed")
		return
	}
	term.UIOK(u.out, "The image %s is up to date", u.o.image)
	if p := u.portable[u.o.image]; p.NewerSnapshot != "" {
		term.UINote(u.out, "Its packages are from %s. To use the newer archive of %s, add -update-packages", snapshotDate(p.Snapshot), snapshotDate(p.NewerSnapshot))
	}
}

// show prints the plan: the components of the host, and the VMs that need
// something.
func (u *upgrader) show() {
	t := term.NewTable("COMPONENT", "INSTALLED", "AVAILABLE", "ACTION")
	var why [][2]string
	vaults := false
	for _, i := range u.plan.Items {
		vaults = vaults || i.Action == upgrade.UpgradeVault
		if i.Component == upgrade.Machines && i.State != upgrade.Outdated {
			continue
		}
		style := ""
		switch {
		case i.State == upgrade.Outdated:
			style = term.AnsiYellow
		case i.State == upgrade.Unknown:
			style = term.AnsiDim
		}
		label := app.UpgradeLabel(i)
		available := i.Available
		if i.State == upgrade.Current && available == "" {
			available = i.Installed
		}
		t.AddStyled([]string{label, app.Dash(term.Clean(i.Installed)), app.Dash(term.Clean(available)), app.UpgradeActionLabel(i)}, []string{"", "", "", style})
		for _, text := range []string{i.Reason, i.Note, i.Command} {
			if text != "" {
				why = append(why, [2]string{label, term.Clean(text)})
				label = ""
			}
		}
	}
	t.Print(u.out)
	if len(why) > 0 {
		fmt.Fprintln(u.out)
		term.UIRows(u.out, why...)
	}
	fmt.Fprintln(u.out)
	if vaults {
		term.UINote(u.out, "An encrypted vault opens only with the kernel and image that its VM uses now. The upgrade changes it to open with the new ones. Its data stays the same")
	}
}
