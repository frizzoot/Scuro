package cli

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"scuro/internal/app"
	"scuro/internal/term"
	"scuro/internal/upgrade"
)

// upgradeWork reads the host and changes its kernels and images. Tests replace
// it. Machines change through the daemon.
type upgradeWork interface {
	facts(d app.UpgradeDeps) (*app.UpgradeFacts, error)
	// check finds what would stop the steps later, before anything changes.
	check(u *upgrader, steps []upgrade.Item) error
	// prepare gets the programs and downloads that the steps share.
	prepare(u *upgrader, steps []upgrade.Item) error
	kernel(u *upgrader, i upgrade.Item) error
	image(u *upgrader, i upgrade.Item) error
	// gpu makes the driver volume, and the GPU kernel before it if kernel is
	// set.
	gpu(u *upgrader, kernel bool, driver string) error
	// backup saves a vault to path, and the image build that opens it.
	backup(name, recipientFile, path string) error
}

// errReported: the step printed its own error.
var errReported = errors.New("reported")

// hinted is an error with what to do about it.
type hinted struct {
	error
	hints []string
}

func hint(err error, hints ...string) error { return hinted{err, hints} }

// report prints err, unless the step that failed printed it.
func (u *upgrader) report(err error) {
	if errors.Is(err, errReported) {
		return
	}
	var h hinted
	errors.As(err, &h)
	term.UIErr(u.err, term.ErrText(err), h.hints...)
}

// run carries out the plan, one component after another, and stops at the first
// one that fails. Only the stopped VMs after a failed one still get their turn.
// There is no record of the progress: another run compares the
// versions again and does what is left.
func (u *upgrader) run() int {
	outdated := u.plan.Outdated()
	u.show()
	if outdated == 0 {
		u.upToDate()
		if u.notCompared() {
			return 1
		}
		return 0
	}
	for _, i := range u.plan.Items {
		if i.Component == upgrade.Programs && i.State == upgrade.Outdated {
			term.UIErr(u.err, "The running Scuro services are not the installed programs, so nothing was changed", i.Note+": "+i.Command)
			return 1
		}
	}
	steps := u.plan.Ready()
	if u.o.image != "" {
		i, _ := u.plan.Find(upgrade.Images, u.o.image)
		switch {
		case len(steps) == 0:
			term.UIErr(u.err, "The image "+u.o.image+" cannot be upgraded now. Nothing was changed")
			if i.Action != upgrade.Manual { // the list above has the reason of that
				u.left(u.plan)
			}
			return 1
		case u.o.offline && i.Action == upgrade.Rebuild:
			term.UIErr(u.err, "The image "+u.o.image+" must be built, and a build downloads packages. Nothing was changed",
				"Run the command without -offline. To only see the plan, add -check")
			return 1
		case isPortable(i):
			u.showRebuild(i)
			if u.o.review != "" && u.o.review != i.Rebuild.Review {
				term.UIErr(u.err, "The image, its recipe or this host changed after the review. Nothing was built", "Review the rebuild again")
				return 1
			}
			// The digest says that somebody saw exactly this rebuild.
			if i.Rebuild.State == upgrade.NeedsReview && !u.asks && u.o.review == "" {
				term.UIErr(u.err, "A person must review this rebuild first. Nothing was changed", "Run the command in a terminal, without -y")
				return 1
			}
		}
		u.showSubstitute()
	}
	if len(steps) == 0 {
		term.UIWarn(u.out, "%d %s out of date, and nothing can be upgraded now", outdated, term.Plural(outdated, "component is", "components are"))
		u.left(u.plan)
		return 0
	}
	if err := u.backupChoice(steps); err != nil {
		u.report(err)
		return 1
	}
	if err := u.work.check(u, steps); err != nil {
		u.report(err)
		return 1
	}
	if slices.ContainsFunc(steps, func(i upgrade.Item) bool { return i.Name != "driver" && kernelStep(i) && i.Action == upgrade.Rebuild }) {
		term.UINote(u.out, "Each kernel build takes %s", kernelBuildTime)
	}
	ok, rc := confirmAction(u.in, u.out, u.err, u.o.yes, "An upgrade can take a long time and asks for sudo. Run it in a terminal, or add -y", "Nothing was changed", u.question(steps))
	if !ok {
		return rc
	}
	if err := u.do(steps); err != nil {
		u.report(err)
		u.stopped()
		return 1
	}
	return u.finish()
}

func kernelStep(i upgrade.Item) bool {
	return i.Component == upgrade.Kernel || i.Component == upgrade.GPU
}

// question names the VMs that stop, because that is what people notice.
func (u *upgrader) question(steps []upgrade.Item) string {
	if u.o.image != "" {
		return "Upgrade the image " + u.o.image + "?"
	}
	q := fmt.Sprintf("Upgrade %d %s", len(steps), term.Plural(len(steps), "component", "components"))
	var stop []string
	for _, i := range steps {
		if i.Component == upgrade.Machines && u.running(i.Name) {
			stop = append(stop, i.Name)
		}
	}
	if len(stop) > 0 {
		q += " and restart " + strings.Join(stop, ", ")
	}
	return q + "?"
}

func (u *upgrader) running(name string) bool {
	return slices.ContainsFunc(u.facts.Machines, func(m upgrade.Machine) bool { return m.Name == name && m.Running })
}

// do carries out the steps in the order in which they depend on each other: the
// CPU kernel and its images, the GPU kernel with its driver and images, and then
// the machines.
func (u *upgrader) do(steps []upgrade.Item) error {
	if err := u.work.prepare(u, steps); err != nil {
		return err
	}
	find := func(part upgrade.Component, name string) (upgrade.Item, bool) {
		return upgrade.Plan{Items: steps}.Find(part, name)
	}
	if i, ok := find(upgrade.Kernel, "cpu"); ok {
		if err := u.step(i, func() error { return u.work.kernel(u, i) }); err != nil {
			return err
		}
	}
	images := func(gpu bool) error {
		for _, i := range steps {
			if i.Component != upgrade.Images || u.usesGPUKernel(i.Name) != gpu {
				continue
			}
			if err := u.step(i, func() error { return u.work.image(u, i) }); err != nil {
				return err
			}
		}
		return nil
	}
	if err := images(false); err != nil {
		return err
	}
	if driver, ok := find(upgrade.GPU, "driver"); ok {
		kernel, both := find(upgrade.GPU, "gpu")
		u.heading("Upgrading the " + map[bool]string{true: "GPU kernel and driver", false: "GPU driver"}[both])
		if err := u.work.gpu(u, both, driver.Available); err != nil {
			return err
		}
		if both {
			u.finished(kernel)
		}
		u.finished(driver)
	}
	if err := images(true); err != nil {
		return err
	}
	var names []string
	for _, i := range steps {
		if i.Component == upgrade.Machines {
			names = append(names, i.Name)
		}
	}
	if len(names) == 0 {
		return nil
	}
	return u.machines(names)
}

func (u *upgrader) usesGPUKernel(image string) bool {
	return slices.ContainsFunc(u.facts.Images, func(im upgrade.Image) bool { return im.Name == image && im.KernelKind == "gpu" })
}

// step does one component and remembers it for the summary.
func (u *upgrader) step(i upgrade.Item, do func() error) error {
	u.heading("Upgrading " + upgradeName(i))
	if err := do(); err != nil {
		return err
	}
	u.finished(i)
	return nil
}

func (u *upgrader) finished(i upgrade.Item) {
	text := map[upgrade.Action]string{
		upgrade.Install: "Installed from the package", upgrade.Rebuild: "Built",
		upgrade.Restart: "Restarted", upgrade.UpgradeVault: "Upgraded the vault",
	}[i.Action]
	u.done = append(u.done, [2]string{app.UpgradeLabel(i), text})
}

func (u *upgrader) heading(text string) {
	fmt.Fprintf(u.out, "\n%s %s\n", term.Paint(u.out, term.AnsiBold, "==>"), term.Clean(text))
}

// upgradeName names a component inside a sentence.
func upgradeName(i upgrade.Item) string {
	switch i.Component {
	case upgrade.Images:
		return "the image " + i.Name
	case upgrade.Machines:
		return "the VM " + i.Name
	}
	return "the CPU kernel"
}

// stopped says what a failed upgrade did before it stopped.
func (u *upgrader) stopped() {
	if len(u.done) == 0 {
		term.UINote(u.out, "Nothing was upgraded")
		return
	}
	term.UINote(u.out, "These components were upgraded. Run the same command again to continue with the rest")
	term.UIRows(u.out, u.done...)
}

// finish compares the versions again and reports what is left.
func (u *upgrader) finish() int {
	fmt.Fprintln(u.out)
	term.UIOK(u.out, "Upgraded %d %s", len(u.done), term.Plural(len(u.done), "component", "components"))
	term.UIRows(u.out, u.done...)
	u.o.offline = true // the first comparison of this run asked kernel.org
	if err := u.read(); err != nil {
		u.unreadable(err)
		return 1
	}
	var old []string
	for _, im := range u.facts.Images {
		if im.Name == u.o.image {
			old = u.usedBy(im.Name, im.Manifest)
		}
	}
	if len(old) > 0 {
		term.UIWarn(u.out, "These VMs still use the earlier build: %s", strings.Join(old, ", "))
		term.UINote(u.out, "Upgrade them: scuro upgrade -only machines -restart")
	}
	if n := u.plan.Outdated(); n > 0 {
		term.UIWarn(u.out, "%d %s still out of date", n, term.Plural(n, "component is", "components are"))
		u.left(u.plan)
	}
	return 0
}

// left prints the command or the reason for each component that is still out of
// date.
func (u *upgrader) left(p upgrade.Plan) {
	var rows [][2]string
	restart, again := false, false
	for _, i := range p.Items {
		switch {
		case i.State != upgrade.Outdated:
		case len(i.WaitsFor) > 0:
			rows = append(rows, [2]string{app.UpgradeLabel(i), "Cannot change while these VMs run: " + term.Clean(strings.Join(i.WaitsFor, ", "))})
			restart = restart || !u.o.restart
		case i.NeedsRestart:
			rows = append(rows, [2]string{app.UpgradeLabel(i), "Needs a restart"})
			restart = true
		case i.Action == upgrade.Manual:
			rows = append(rows, [2]string{app.UpgradeLabel(i), term.Clean(strings.TrimSuffix(i.Note+": "+i.Command, ": "))})
		default:
			rows = append(rows, [2]string{app.UpgradeLabel(i), term.Clean(i.Reason)})
			again = true
		}
	}
	term.UIRows(u.out, rows...)
	switch {
	case restart && u.o.image != "":
		term.UINote(u.out, "Stop these VMs, then run the same command again")
	case restart:
		term.UINote(u.out, "To restart these VMs with the new versions: scuro upgrade%s -restart", u.onlyFlags())
	case again:
		term.UINote(u.out, "To upgrade the rest: scuro upgrade%s", u.onlyFlags())
	}
}

func (u *upgrader) onlyFlags() string {
	out := ""
	for _, p := range u.o.only {
		out += " -only " + string(p)
	}
	if u.o.image != "" {
		out += " -image " + u.o.image
	}
	if u.o.packages {
		out += " -update-packages"
	}
	if u.substitute != "" {
		out += " -root " + argQuote(u.o.root)
	}
	return out
}
