package daemon

import (
	"strings"
	"testing"

	"scuro/internal/chansec"
	"scuro/internal/helperipc"
	"scuro/internal/vaultbackup"
	"scuro/internal/vaultformat"
)

func vaultPeerDaemon(t *testing.T) *Daemon {
	t.Helper()
	d, _ := newControlLife(t)
	var err error
	d.Saved, err = OpenSaved(t.TempDir(), d.Log)
	if err != nil {
		t.Fatal(err)
	}
	d.ID, err = chansec.NewIdentity("router.scuro")
	if err != nil {
		t.Fatal(err)
	}
	text := strings.Replace(pol, `"network":{}`, `"network":{"host_exec":true,"remote":[{"peer":"lab","vm":"web","port":80}],"secure_channel":"required"}`, 1)
	if err := d.Saved.Put(SavedVM{Name: "demo", Owner: 1000, Image: "base", Policy: text, Instance: "stopped-original"}); err != nil {
		t.Fatal(err)
	}
	return d
}

func TestVaultMaintenanceKeepsPeerAndHostExecRoutesUnavailable(t *testing.T) {
	d := vaultPeerDaemon(t)
	status := helperipc.VaultUpgradePlanned
	var starts []helperipc.Request
	d.Helper = helperFunc(func(req helperipc.Request) (*helperipc.Response, error) {
		switch req.Op {
		case helperipc.OpList:
			return &helperipc.Response{}, nil // maintenance guest has powered off
		case helperipc.OpStart:
			if _, routed := d.VMs.ByName("demo"); routed {
				t.Fatal("maintenance boot became routable")
			}
			if req.Owner != 1000 || req.Image != "base" || req.TrustKey == "" {
				t.Fatal("maintenance lost owner/image/channel binding")
			}
			starts = append(starts, req)
			return &helperipc.Response{VMs: []helperipc.VMInfo{{Name: "demo", Instance: "maintenance"}}}, nil
		case helperipc.OpVaultShow:
			boot := &vaultbackup.Boot{Image: "base", ManifestDigest: "sha256:" + strings.Repeat("a", 64), Cmdline: "scuro.vault=seal"}
			return &helperipc.Response{Vaults: []helperipc.VaultInfo{{Name: "demo", Upgrade: status, Boot: boot}}}, nil
		default:
			t.Fatalf("unexpected maintenance side effect: %s", req.Op)
			return nil, nil
		}
	})
	must(t, changeControl(d, 1000, false, helperipc.ControlNetworkBlock))
	for _, stage := range []string{helperipc.VaultUpgradePlan, helperipc.VaultUpgradeApply} {
		if stage == helperipc.VaultUpgradeApply {
			status = helperipc.VaultUpgradeReady
		}
		// Even root's call must operate as the saved owner, never the supplied
		// Owner field. Maintenance is not an exec/MCP or paired-host start.
		must(t, d.DoAs(0, helperipc.Request{Op: helperipc.OpVaultUpgrade, Name: "demo", Owner: 2000, VaultUpgrade: stage}))
		if _, routed := d.VMs.ByName("demo"); routed {
			t.Fatal("maintenance registered peer/exec routes")
		}
		if !d.Controls.TrafficBlocked(1000) {
			t.Fatal("maintenance released the network hold")
		}
	}
	if len(starts) != 2 || starts[0].VaultUpgrade != vaultformat.UpgradeMeasure || starts[1].VaultUpgrade != vaultformat.UpgradeReseal {
		t.Fatal("maintenance did not use the separate measure/reseal boots")
	}
	sv, _ := d.Saved.Get("demo")
	if sv.Owner != 1000 || sv.Instance != "stopped-original" {
		t.Fatal("maintenance changed saved instance authority")
	}
}

// The maintenance boot takes minutes, and the saved VM or the controls can
// change meanwhile.
func TestVaultUpgradeKeepsAChangeMadeMeanwhile(t *testing.T) {
	d := vaultPeerDaemon(t)
	old, _ := d.Saved.Get("demo")
	applied := strings.Replace(old.Policy, `"port":80`, `"port":81`, 1)
	var during func()
	d.Helper = helperFunc(func(req helperipc.Request) (*helperipc.Response, error) {
		switch req.Op {
		case helperipc.OpStart:
			during()
			return &helperipc.Response{VMs: []helperipc.VMInfo{{Name: "demo", Instance: "maintenance"}}}, nil
		case helperipc.OpVaultShow:
			boot := &vaultbackup.Boot{Image: "base", ManifestDigest: "sha256:" + strings.Repeat("a", 64), Cmdline: "scuro.vault=seal"}
			return &helperipc.Response{Vaults: []helperipc.VaultInfo{{Name: "demo", Upgrade: helperipc.VaultUpgradeReady, UpgradeID: "id", Boot: boot}}}, nil
		}
		return &helperipc.Response{}, nil
	})
	apply := helperipc.Request{Op: helperipc.OpVaultUpgrade, Name: "demo", VaultUpgrade: helperipc.VaultUpgradeApply, UpgradeID: "id", Policy: strings.Replace(old.Policy, `"port":80`, `"port":82`, 1)}
	during = func() {
		sv := old
		sv.Policy = applied
		if err := d.Saved.Put(sv); err != nil {
			t.Fatal(err)
		}
	}
	if r := d.DoAs(1000, apply); !strings.Contains(r.Error, "changed at the same time") {
		t.Fatalf("%+v", r)
	}
	if sv, _ := d.Saved.Get("demo"); sv.Policy != applied {
		t.Fatalf("the change was lost: %s", sv.Policy)
	}
	during = func() {}
	must(t, d.DoAs(1000, apply))
	if sv, _ := d.Saved.Get("demo"); sv.Policy != apply.Policy || sv.Instance != old.Instance {
		t.Fatalf("saved %+v", sv)
	}
}

// A restored vault, or one whose VM was removed, moves with the policy that
// the caller gives. Otherwise nothing could open it once the host refuses its
// image build.
func TestVaultUpgradeWithoutASavedVM(t *testing.T) {
	d := vaultPeerDaemon(t)
	sv, _ := d.Saved.Get("demo")
	if err := d.Saved.Delete("demo"); err != nil {
		t.Fatal(err)
	}
	status := helperipc.VaultUpgradePlanned
	var starts []helperipc.Request
	d.Helper = helperFunc(func(req helperipc.Request) (*helperipc.Response, error) {
		switch req.Op {
		case helperipc.OpStart:
			starts = append(starts, req)
			return &helperipc.Response{VMs: []helperipc.VMInfo{{Name: "demo", Instance: "maintenance"}}}, nil
		case helperipc.OpVaultShow:
			if req.Owner != 0 && req.Owner != 1000 {
				return &helperipc.Response{Error: helperipc.ErrNoVault.Error()}, nil
			}
			boot := &vaultbackup.Boot{Image: "base", ManifestDigest: "sha256:" + strings.Repeat("a", 64), Cmdline: "scuro.vault=seal"}
			return &helperipc.Response{Vaults: []helperipc.VaultInfo{{Name: "demo", OwnerUID: 1000, Upgrade: status, UpgradeID: "id", Boot: boot}}}, nil
		}
		return &helperipc.Response{}, nil
	})
	plan := helperipc.Request{Op: helperipc.OpVaultUpgrade, Name: "demo", VaultUpgrade: helperipc.VaultUpgradePlan, Policy: sv.Policy}

	noPolicy := plan
	noPolicy.Policy = ""
	if r := d.DoAs(1000, noPolicy); !strings.Contains(r.Error, "needs its policy") {
		t.Fatalf("%+v", r)
	}
	if r := d.DoAs(2000, plan); !strings.Contains(r.Error, helperipc.ErrNoVault.Error()) || len(starts) != 0 {
		t.Fatalf("another user: %+v", r)
	}
	for _, uid := range []int{1000, 0} {
		starts = nil
		status = helperipc.VaultUpgradePlanned
		must(t, d.DoAs(uid, plan))
		status = helperipc.VaultUpgradeReady
		apply := plan
		apply.VaultUpgrade, apply.UpgradeID = helperipc.VaultUpgradeApply, "id"
		must(t, d.DoAs(uid, apply))
		if len(starts) != 2 || starts[0].Owner != 1000 || starts[0].Image != "base" || starts[1].Owner != 1000 || starts[1].VaultUpgrade != vaultformat.UpgradeReseal {
			t.Fatalf("%+v", starts)
		}
		if _, saved := d.Saved.Get("demo"); saved {
			t.Fatal("the upgrade saved a VM")
		}
	}
	// A VM that is created during the check is not the vault's.
	status = helperipc.VaultUpgradePlanned
	must(t, d.DoAs(1000, plan))
	if err := d.Saved.Put(sv); err != nil {
		t.Fatal(err)
	}
	status = helperipc.VaultUpgradeReady
	if err := d.upgradeStep(SavedVM{Name: "demo", Owner: 1000, Image: "base", Policy: sv.Policy, vaultOnly: true}, sv.Policy, vaultformat.UpgradeReseal, "id"); err == nil || !strings.Contains(err.Error(), "changed at the same time") {
		t.Fatal(err)
	}
}

func TestVaultMaintenanceCannotBypassOwnerOrExecutionHolds(t *testing.T) {
	for _, scenario := range []string{"other-owner", "personal-pause", "host-pause"} {
		t.Run(scenario, func(t *testing.T) {
			d := vaultPeerDaemon(t)
			uid := 1000
			switch scenario {
			case "other-owner":
				uid = 2000
			case "personal-pause":
				must(t, changeControl(d, 1000, false, helperipc.ControlVMsPause))
			case "host-pause":
				must(t, changeControl(d, 0, true, helperipc.ControlVMsPause))
			}
			d.Helper = helperFunc(func(helperipc.Request) (*helperipc.Response, error) {
				t.Fatal("refused maintenance reached the helper")
				return nil, nil
			})
			for _, stage := range []string{helperipc.VaultUpgradePlan, helperipc.VaultUpgradeApply} {
				if r := d.DoAs(uid, helperipc.Request{Op: helperipc.OpVaultUpgrade, Name: "demo", VaultUpgrade: stage}); r.Error == "" {
					t.Fatal("maintenance bypassed ownership or a pause hold")
				}
			}
		})
	}
}

func TestPreviousBootPreservesApprovedPolicy(t *testing.T) {
	d, life := newLife(t)
	dir := t.TempDir()
	var err error
	d.Saved, err = OpenSaved(dir, d.Log)
	if err != nil {
		t.Fatal(err)
	}
	sv := SavedVM{Name: "demo", Owner: 1000, Image: "base", Policy: pol}
	boot := &vaultbackup.Boot{Image: "base", ManifestDigest: "sha256:" + strings.Repeat("a", 64), Cmdline: "scuro.vault=seal"}
	if err := d.Saved.savePreviousPolicy(sv, boot); err != nil {
		t.Fatal(err)
	}
	sv.Policy = pol + "\n" // same measured boot, separately identifiable approved policy text
	if err := d.Saved.Put(sv); err != nil {
		t.Fatal(err)
	}
	d.Saved, err = OpenSaved(dir, d.Log)
	if err != nil {
		t.Fatal(err)
	}
	d.Helper = helperFunc(func(req helperipc.Request) (*helperipc.Response, error) {
		switch req.Op {
		case helperipc.OpVaultShow:
			return &helperipc.Response{Vaults: []helperipc.VaultInfo{{Name: "demo", Boot: boot, Upgrade: helperipc.VaultUpgradeReady, UpgradeID: "current-target"}}}, nil
		case helperipc.OpStart:
			if req.VaultUpgrade != helperipc.VaultBootPrevious || req.Policy != pol {
				t.Fatalf("recovery start used the wrong policy or mode: %+v", req)
			}
		}
		return life.Do(req)
	})
	bad := d.DoAs(1000, helperipc.Request{Op: helperipc.OpVaultUpgrade, Name: "demo", VaultUpgrade: helperipc.VaultUpgradeApply, UpgradeID: "replaced-target"})
	if !strings.Contains(bad.Error, "new versions changed") {
		t.Fatalf("a different target was not rejected: %+v", bad)
	}
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStartSaved, Name: "demo", VaultUpgrade: helperipc.VaultBootPrevious}))
	if saved, _ := d.Saved.Get("demo"); saved.Policy != sv.Policy {
		t.Fatal("recovery replaced the approved policy")
	}
}
