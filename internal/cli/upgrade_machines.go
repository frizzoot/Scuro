package cli

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"scuro/internal/app"
	"scuro/internal/helperipc"
	"scuro/internal/term"
	"scuro/internal/upgrade"
)

// How long a VM may take to become healthy after a start, and how often that is
// checked.
var (
	healthWait = 3 * time.Minute
	healthPoll = 2 * time.Second
)

// upgradeVM is a machine that this run brings to the new versions.
type upgradeVM struct {
	item     upgrade.Item
	instance string // of the boot that ran before, or ""
	stopped  bool   // this run stopped it
	moved    bool   // its vault opens for the new boot
	// oldImage: the installed image is the one it used before. Only then can
	// its previous boot still start after a VM used the new image.
	oldImage bool
}

// backupChoice needs a decision about backups before a vault key moves. On a
// terminal the answer to a question is enough.
func (u *upgrader) backupChoice(steps []upgrade.Item) error {
	names := movingVaults(steps)
	if len(names) == 0 || u.o.noBackup {
		return nil
	}
	if u.o.backupDir == "" {
		what := "the encrypted " + term.Plural(len(names), "vault", "vaults") + " of " + strings.Join(names, ", ")
		if u.asks && confirmYes(u.in, u.out, "The upgrade changes "+what+". Continue without a backup?") {
			u.o.noBackup = true
			return nil
		}
		return hint(fmt.Errorf("the upgrade changes %s, and no backup directory was given", what),
			"Save backups with -backup-dir DIR -recipient-file FILE, or continue without them with -no-backup",
			"scuro vault keygen makes the recovery key for -recipient-file")
	}
	if err := app.CheckVaultRecipient(u.o.recipientFile); err != nil {
		return fmt.Errorf("cannot use the recovery key %s: %w", u.o.recipientFile, err)
	}
	st, err := os.Stat(u.o.backupDir)
	if err == nil && !st.IsDir() {
		err = errors.New("it is not a directory")
	}
	if err != nil {
		return fmt.Errorf("cannot use the backup directory: %w", err)
	}
	return nil
}

func movingVaults(steps []upgrade.Item) []string {
	var out []string
	for _, i := range steps {
		if i.Action == upgrade.UpgradeVault {
			out = append(out, i.Name)
		}
	}
	return out
}

// machines brings the named VMs to the installed versions. The steps before it
// changed those, so the plan is made again. A VM that was not in the first
// plan is left alone.
//
// A new image counts as used from the first start of a VM on it, and older
// builds are refused from then on. So every vault moves before the first start.
func (u *upgrader) machines(names []string) error {
	plan, err := u.machinePlan()
	if err != nil {
		return err
	}
	now, err := savedVMs()
	if err != nil {
		return err
	}
	var sealed, rest []*upgradeVM
	for _, i := range plan.Ready() {
		if !slices.Contains(names, i.Name) {
			continue
		}
		vm := &upgradeVM{item: i, oldImage: u.sameImage(i.Name)}
		if v, ok := now[i.Name]; ok && app.State(v) != helperipc.StateStopped {
			vm.instance = v.Instance
		}
		if i.Action == upgrade.UpgradeVault {
			sealed = append(sealed, vm)
		} else if vm.instance != "" {
			rest = append(rest, vm)
		}
	}
	failed := false
	for _, vm := range sealed {
		// One vault that cannot change must not hold back the others for good.
		// But no other VM stops for an upgrade that already failed.
		if failed && vm.instance != "" {
			continue
		}
		u.heading("Upgrading the vault of " + vm.item.Name)
		if err := u.moveVault(vm); err != nil {
			u.report(err)
			failed = true
		} else if !vm.stopped {
			u.finished(vm.item)
		}
	}
	if failed {
		// No VM uses the new image yet, so every old build still starts.
		u.startAgain(sealed, func(*upgradeVM) bool { return true })
		return errReported
	}
	for n, vm := range sealed {
		if !vm.stopped {
			continue
		}
		u.heading("Starting the VM " + vm.item.Name)
		if err := u.start(vm); err != nil {
			u.report(err)
			u.startAgain(sealed[n+1:], func(vm *upgradeVM) bool { return vm.oldImage })
			return errReported
		}
		u.finished(vm.item)
	}
	for _, vm := range rest {
		u.heading("Restarting the VM " + vm.item.Name)
		if err := u.stop(vm); err != nil {
			return err
		}
		if err := u.start(vm); err != nil {
			return err
		}
		u.finished(vm.item)
	}
	return nil
}

// machinePlan compares the VMs with the versions that are installed now.
func (u *upgrader) machinePlan() (upgrade.Plan, error) {
	facts, err := u.work.facts(u.deps(true))
	if err != nil {
		return upgrade.Plan{}, err
	}
	u.facts = facts
	return upgrade.Make(facts.Facts, upgrade.Options{Only: []upgrade.Component{upgrade.Machines}, Restart: u.o.restart}), nil
}

// moveVault stops the VM, saves its vault with the build that opens it, and
// moves its key to the installed versions.
func (u *upgrader) moveVault(vm *upgradeVM) error {
	name := vm.item.Name
	if vm.instance != "" {
		if err := u.stop(vm); err != nil {
			return err
		}
		// The vault can be ready for the installed versions already, when the VM
		// ran on its previous boot after an upgrade that failed.
		plan, err := u.machinePlan()
		if err != nil {
			return err
		}
		switch i, _ := plan.Find(upgrade.Machines, name); {
		case i.State != upgrade.Outdated:
			vm.moved = true
			term.UIOK(u.out, "The vault of %s was upgraded before", name)
			return nil
		case i.Action != upgrade.UpgradeVault:
			return fmt.Errorf("the vault of %s was not upgraded: %s", name, i.Note)
		}
	}
	if !u.o.noBackup {
		path := filepath.Join(u.o.backupDir, name+"-"+time.Now().Format("20060102-150405")+".scuro-vault")
		if err := u.work.backup(name, u.o.recipientFile, path); err != nil {
			return fmt.Errorf("the backup of %s failed, so its vault was not upgraded: %w", name, err)
		}
		term.UIOK(u.out, "Backed up the vault of %s and its image", name)
		term.UIRows(u.out, [2]string{"Backup", path})
	}
	uiProgress(u.out, vaultUpgradeProgress[0], name)
	v, err := vaultUpgradeStep(helperipc.Request{Op: helperipc.OpVaultUpgrade, Name: name, VaultUpgrade: helperipc.VaultUpgradePlan})
	if err != nil {
		return fmt.Errorf("the vault of %s cannot be prepared for the new versions: %w", name, err)
	}
	uiProgress(u.out, vaultUpgradeProgress[1], name)
	if _, err := vaultUpgradeStep(helperipc.Request{Op: helperipc.OpVaultUpgrade, Name: name, VaultUpgrade: helperipc.VaultUpgradeApply, UpgradeID: v.UpgradeID}); err != nil {
		return fmt.Errorf("the vault of %s was not upgraded: %w", name, err)
	}
	vm.moved = true
	term.UIOK(u.out, "Upgraded the vault of %s", name)
	term.UIRows(u.out, [2]string{"Changes", term.Clean(strings.Join(v.UpgradeChanges, ", "))})
	return nil
}

// startAgain starts the VMs that this run stopped, after a failure, so they do
// not stay off. old reports whether the previous boot of a VM can still start.
// The key of a moved vault opens for both.
func (u *upgrader) startAgain(vms []*upgradeVM, old func(*upgradeVM) bool) {
	for _, vm := range vms {
		if !vm.stopped {
			continue
		}
		req, with := app.ChangeStartSaved(vm.item.Name).Req, "the new versions"
		if old(vm) {
			with = "the versions that it used before"
			if vm.moved {
				req.VaultUpgrade = helperipc.VaultBootPrevious
			}
		}
		if _, err := daemonDo(req); err != nil {
			term.UIErr(u.err, fmt.Sprintf("The VM %s did not start again: %s", vm.item.Name, term.ErrText(err)), "Read its log: scuro logs "+vm.item.Name)
			continue
		}
		term.UINote(u.out, "Started %s again with %s", vm.item.Name, with)
	}
}

// stop shuts the VM down cleanly. It never powers off a VM that does not stop,
// or one that somebody started in the meantime.
func (u *upgrader) stop(vm *upgradeVM) error {
	req := app.ChangeStop(vm.item.Name, false, helperipc.MaxStopTimeout).Req
	req.ExpectedInstance = vm.instance
	uiProgress(u.out, "Requesting shutdown of %s. Waiting up to %d seconds", vm.item.Name, req.Timeout)
	if _, err := daemonDo(req); err != nil {
		return hint(fmt.Errorf("the VM %s did not stop, so it was not upgraded: %w", vm.item.Name, err),
			"Stop it with scuro stop "+vm.item.Name+", then run the same command again")
	}
	vm.stopped = true
	return nil
}

// start starts the VM and waits until its agent answers.
func (u *upgrader) start(vm *upgradeVM) error {
	name := vm.item.Name
	logs := "Read its log: scuro logs " + name
	resp, err := daemonDo(app.ChangeStartSaved(name).Req)
	if err != nil {
		return hint(fmt.Errorf("the VM %s did not start with the new versions: %w", name, err), logs)
	}
	if len(resp.VMs) != 1 || resp.VMs[0].Instance == "" {
		return hint(fmt.Errorf("the start of %s ended, but its reply does not confirm the new boot", name), "Check the VM: scuro ps -a")
	}
	busy := app.UIBusy("Waiting until %s is healthy", name)
	why := waitHealthy(name, resp.VMs[0].Instance)
	busy.Stop()
	if why != "" {
		hints := []string{logs}
		if vm.moved && vm.oldImage {
			hints = append(hints, "It can still start with its previous versions: scuro stop "+name+", then scuro start -recover "+name)
		}
		return hint(fmt.Errorf("the VM %s is not healthy with the new versions: %s", name, why), hints...)
	}
	term.UIOK(u.out, "Started %s with the new versions", name)
	return nil
}

// sameImage reports whether the VM uses the installed image, so that only its
// kernel or driver is old.
func (u *upgrader) sameImage(name string) bool {
	for _, m := range u.facts.Machines {
		if m.Name != name {
			continue
		}
		return slices.ContainsFunc(u.facts.Images, func(im upgrade.Image) bool { return im.Name == m.Image && im.Manifest == m.Manifest })
	}
	return false
}

// waitHealthy waits until this boot of the VM answers, and gives the reason if
// it does not. A guest without health reports counts as healthy when it runs.
func waitHealthy(name, instance string) string {
	deadline := time.Now().Add(healthWait)
	for {
		vms, err := savedVMs()
		v, ok := vms[name]
		switch {
		case err != nil:
			if time.Now().After(deadline) {
				return term.ErrText(err)
			}
		case !ok || v.Instance != instance || app.State(v) == helperipc.StateStopped:
			return "it stopped"
		case v.Health == helperipc.HealthOK || v.Health == "":
			return ""
		case time.Now().After(deadline):
			return fmt.Sprintf("its agent did not answer in %d seconds", int(healthWait.Seconds()))
		}
		time.Sleep(healthPoll)
	}
}

// savedVMs lists the VMs by name, with the stopped ones.
func savedVMs() (map[string]helperipc.VMInfo, error) {
	resp, err := daemonDo(helperipc.Request{Op: helperipc.OpList, All: true})
	if err != nil {
		return nil, err
	}
	out := map[string]helperipc.VMInfo{}
	for _, v := range resp.VMs {
		out[v.Name] = v
	}
	return out, nil
}

// daemonDo sends req and turns a refusal into an error.
func daemonDo(req helperipc.Request) (*helperipc.Response, error) {
	resp, err := app.DaemonCall(req)
	if err != nil {
		return nil, err
	}
	if resp.Error != "" {
		return nil, errors.New(resp.Error)
	}
	return resp, nil
}

// vaultUpgradeStep does one step of the move of a vault key.
func vaultUpgradeStep(req helperipc.Request) (helperipc.VaultInfo, error) {
	resp, err := daemonDo(req)
	if err != nil {
		return helperipc.VaultInfo{}, err
	}
	if len(resp.Vaults) != 1 {
		return helperipc.VaultInfo{}, errors.New("the daemon did not report the vault")
	}
	return resp.Vaults[0], nil
}
