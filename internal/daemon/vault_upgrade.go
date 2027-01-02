package daemon

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"scuro/internal/chansec"
	"scuro/internal/helperipc"
	"scuro/internal/policy"
	"scuro/internal/vaultformat"
)

// upgradeStepTimeout bounds one maintenance boot: it measures or reseals and
// powers off within seconds; a guest that does neither is switched off.
var upgradeStepTimeout = 3 * time.Minute

// vaultUpgrade plans or applies the move of a saved VM's vault key to its
// current image build and settings. The daemon only sequences the steps: the
// helper computes the target and the guest moves the key (see the helper's
// vault_upgrade.go). The maintenance boots are never registered with the
// router, so they have no network.
//
// plan runs the measure step and reports what would change. apply runs the
// reseal step for the target the helper kept from the plan and, when that
// worked, saves the new policy so the next start is the new boot.
func (d *Daemon) vaultUpgrade(uid int, req helperipc.Request) helperipc.Response {
	fail := func(err error) helperipc.Response { return helperipc.Response{Error: err.Error()} }
	name := req.Name
	recoverBoot := req.VaultUpgrade == helperipc.VaultRecoverBoot
	sv, ok := d.saved().Get(name)
	if !ok {
		_, unreadable := d.saved().Unreadable(name)
		switch {
		case unreadable:
			return fail(d.notSaved(uid, name, ""))
		case recoverBoot && (req.Image == "" || req.Policy == ""):
			return fail(fmt.Errorf("%s is not a saved VM. Vault boot recovery needs the original image and policy", name))
		case !recoverBoot && req.Policy == "":
			return fail(fmt.Errorf("%s is not a saved VM. The vault upgrade needs its policy", name))
		}
		sv = SavedVM{Name: name, Image: req.Image, Policy: req.Policy, Owner: uid, vaultOnly: true}
		if !recoverBoot {
			// A restored vault, or one whose VM was removed. The helper shows
			// it only to its owner and root.
			v, err := d.showUpgradeVault(sv)
			if err != nil {
				return fail(err)
			}
			if v.Boot == nil {
				return fail(fmt.Errorf("the vault of %s has no boot record. Run scuro vault recover-boot first", name))
			}
			sv.Image, sv.Owner = v.Boot.Image, v.OwnerUID
		}
	}
	if recoverBoot && req.Image != "" {
		sv.Image = req.Image
	}
	if err := d.canManageSaved(uid, sv); err != nil {
		return fail(err)
	}
	if err := d.executionAllowed(sv.Owner); err != nil {
		return fail(err)
	}
	text := sv.Policy
	if req.Policy != "" {
		text = req.Policy
	}
	p, err := policy.Parse([]byte(text))
	if err != nil {
		return fail(err)
	}
	if p.Name != name {
		return fail(fmt.Errorf("the policy is for %s, not %s", p.Name, name))
	}
	if _, running, err := d.helperVM(name); err != nil {
		return fail(err)
	} else if running {
		return fail(fmt.Errorf("%s is running. Stop it first (scuro stop %s)", name, name))
	}
	switch req.VaultUpgrade {
	case helperipc.VaultRecoverBoot:
		if err := d.upgradeStep(sv, text, helperipc.VaultRecoverBoot, req.RecoveryKernelSHA); err != nil {
			return fail(err)
		}
		v, err := d.showUpgradeVault(sv)
		if err != nil {
			return fail(err)
		}
		if v.Boot == nil || v.Boot.Image != sv.Image || v.UpgradeError != "" {
			return fail(upgradeFailure("the original boot could not be recovered", v))
		}
		return helperipc.Response{Vaults: []helperipc.VaultInfo{v}}
	case helperipc.VaultUpgradePlan:
		if err := d.upgradeStep(sv, text, vaultformat.UpgradeMeasure, ""); err != nil {
			return fail(err)
		}
		v, err := d.showUpgradeVault(sv)
		if err != nil {
			return fail(err)
		}
		if v.Upgrade != helperipc.VaultUpgradePlanned || v.UpgradeError != "" {
			return fail(upgradeFailure("the new versions could not be checked", v))
		}
		return helperipc.Response{Vaults: []helperipc.VaultInfo{v}}
	case helperipc.VaultUpgradeApply:
		original, err := d.showUpgradeVault(sv)
		if err != nil {
			return fail(err)
		}
		if original.UpgradeID != req.UpgradeID {
			return fail(errors.New("the new versions changed after the check. Run scuro vault upgrade again"))
		}
		source, ok, err := d.saved().previousPolicy(sv, original.Boot)
		if err != nil {
			return fail(err)
		}
		if !ok {
			source = sv
			if err := d.saved().savePreviousPolicy(source, original.Boot); err != nil {
				return fail(fmt.Errorf("cannot save the original policy: %w", err))
			}
		}
		if err := d.upgradeStep(sv, source.Policy, vaultformat.UpgradeReseal, req.UpgradeID); err != nil {
			return fail(err)
		}
		v, err := d.showUpgradeVault(sv)
		if err != nil {
			return fail(err)
		}
		if v.Upgrade != helperipc.VaultUpgradeReady || v.UpgradeID != req.UpgradeID || v.UpgradeError != "" {
			return fail(upgradeFailure("the vault was not upgraded and still opens only with its previous versions", v))
		}
		if text != sv.Policy {
			if err := d.saveUpgradedPolicy(sv, text); err != nil {
				return fail(fmt.Errorf("the vault was upgraded, but the new policy could not be saved (%v). Save that policy file with scuro policy apply @%s FILE, then start the VM", err, name))
			}
		}
		d.Log.Info("vault upgrade applied", "name", name, "by_uid", uid, "changes", strings.Join(v.UpgradeChanges, ", "))
		return helperipc.Response{Vaults: []helperipc.VaultInfo{v}}
	}
	return fail(errors.New("vault upgrade: plan or apply"))
}

// saveUpgradedPolicy makes text the saved policy of sv. The maintenance boots
// took minutes without the lifecycle lock, so sv must still be what is saved.
func (d *Daemon) saveUpgradedPolicy(sv SavedVM, text string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	now, err := d.sameSaved(sv)
	if err != nil {
		return err
	}
	now.Policy = text
	return d.saved().Put(now)
}

// sameSaved returns the saved VM behind sv if its owner, image and policy are
// still those of sv. A vault without a saved VM must still have none. The
// caller holds d.mu.
func (d *Daemon) sameSaved(sv SavedVM) (SavedVM, error) {
	now, ok := d.saved().Get(sv.Name)
	if sv.vaultOnly && !ok {
		return sv, nil
	}
	if !ok || now.Definition != sv.Definition || now.Owner != sv.Owner || now.Image != sv.Image || now.Policy != sv.Policy {
		return now, fmt.Errorf("the saved definition of %s changed at the same time", sv.Name)
	}
	return now, nil
}

func (d *Daemon) showUpgradeVault(sv SavedVM) (helperipc.VaultInfo, error) {
	resp, err := d.Helper.Do(helperipc.Request{Op: helperipc.OpVaultShow, Name: sv.Name, Owner: sv.Owner})
	if err != nil {
		return helperipc.VaultInfo{}, err
	}
	if resp.Error != "" {
		return helperipc.VaultInfo{}, errors.New(resp.Error)
	}
	if len(resp.Vaults) != 1 {
		return helperipc.VaultInfo{}, errors.New("the helper did not report the vault")
	}
	return resp.Vaults[0], nil
}

func upgradeFailure(what string, v helperipc.VaultInfo) error {
	if v.UpgradeError != "" {
		return fmt.Errorf("%s: %s", what, v.UpgradeError)
	}
	return errors.New(what)
}

// upgradeStep runs one maintenance boot of sv with policy text and waits for
// the guest to power off.
func (d *Daemon) upgradeStep(sv SavedVM, text, step, upgradeID string) error {
	p, err := policy.Parse([]byte(text))
	if err != nil {
		return err
	}
	secure, err := d.secureFor(p)
	if err != nil {
		return err
	}
	hreq := helperipc.Request{Op: helperipc.OpStart, Policy: text, Image: sv.Image, Owner: sv.Owner, VaultUpgrade: step, UpgradeID: upgradeID}
	if step == helperipc.VaultRecoverBoot {
		hreq.UpgradeID, hreq.RecoveryKernelSHA = "", upgradeID
	}
	if secure {
		hreq.TrustKey = chansec.EncodePin(d.ID.Public)
	}
	d.mu.Lock()
	if err := helperipc.HostChange(); err != nil {
		d.mu.Unlock()
		return err
	}
	if d.hostStops[sv.Name] != 0 {
		d.mu.Unlock()
		return errors.New("a stop of this VM is in progress. Retry after it finishes")
	}
	// The controls and the definition can have changed since the command began.
	err = d.executionAllowed(sv.Owner)
	if err == nil && step != helperipc.VaultRecoverBoot {
		_, err = d.sameSaved(sv)
	}
	if err != nil {
		d.mu.Unlock()
		return err
	}
	resp, err := d.Helper.Do(hreq)
	d.mu.Unlock()
	if err == nil && resp.Error != "" {
		err = errors.New(resp.Error)
	}
	if err != nil {
		return err
	}
	if len(resp.VMs) != 1 || resp.VMs[0].Instance == "" || resp.VMs[0].Name != sv.Name {
		return fmt.Errorf("the helper did not confirm which VM it started to upgrade the vault of %s. Check it with scuro ps", sv.Name)
	}
	instance := resp.VMs[0].Instance
	deadline := time.Now().Add(upgradeStepTimeout)
	for {
		current, running, err := d.helperVM(sv.Name)
		if err == nil && !running {
			return nil
		}
		if err == nil && current.Instance != instance {
			return fmt.Errorf("another VM named %s started during the vault upgrade. Check the vault with scuro vault show", sv.Name)
		}
		if time.Now().After(deadline) {
			stopped, stopErr := d.Helper.Do(helperipc.Request{Op: helperipc.OpStop, Name: sv.Name, ExpectedInstance: instance})
			if stopErr != nil || stopped == nil || stopped.Error != "" {
				return fmt.Errorf("the start of %s for the vault upgrade took too long. Check it with scuro ps and scuro vault show %s", sv.Name, sv.Name)
			}
			return fmt.Errorf("the start of %s for the vault upgrade took too long, so the VM was stopped. Check the vault with scuro vault show %s before the next try", sv.Name, sv.Name)
		}
		time.Sleep(stopPoll)
	}
}
