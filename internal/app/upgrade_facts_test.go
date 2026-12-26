package app

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"scuro/internal/doctor"
	"scuro/internal/helperipc"
	"scuro/internal/imagesig"
	"scuro/internal/kernelstore"
	"scuro/internal/upgrade"
	"scuro/internal/vaultbackup"
)

func newKey(t *testing.T) (*imagesig.PrivateKey, []byte) {
	t.Helper()
	pub, priv, err := imagesig.Generate()
	if err != nil {
		t.Fatal(err)
	}
	k, err := imagesig.ParsePrivate(priv)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(k.Destroy)
	return k, pub
}

func put(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

// upgradeHost is a host with an old package kernel, the debian image of the
// package, a local image, and machines in each state.
func upgradeHost(t *testing.T) UpgradeDeps {
	t.Helper()
	mine, minePub := newKey(t)
	scuro, _ := newKey(t)
	other, _ := newKey(t)
	keyDir, release := t.TempDir(), t.TempDir()
	put(t, filepath.Join(keyDir, "image-signing.pub"), minePub)
	put(t, filepath.Join(keyDir, "kernel-signing.pub"), minePub)
	manifest := []byte(`{"version": 1, "release": 8, "tier": "native", "kernel": "vmlinuz", "root": "root.raw"}`)
	put(t, filepath.Join(release, "debian", "manifest.json"), manifest)
	put(t, filepath.Join(release, "debian", "manifest.sig"), imagesig.Sign(scuro, "debian", manifest))
	put(t, filepath.Join(release, "stranger", "manifest.json"), manifest)
	put(t, filepath.Join(release, "stranger", "manifest.sig"), imagesig.Sign(other, "stranger", manifest))
	put(t, filepath.Join(release, "cpu.tar"), nil)

	uid := os.Getuid()
	stranger := uid + 1
	kernels := map[string]string{"web": "", "sealed": "gpu", "moved": "", "new": "", "empty": "", "once": ""}
	be := func(req helperipc.Request) (*helperipc.Response, error) {
		switch req.Op {
		case helperipc.OpImages:
			return &helperipc.Response{Images: []helperipc.ImageInfo{
				{Name: "debian", Release: 7, Manifest: "sha256:d7", Publisher: scuro.Public().ID, Kernel: "6.18.60-scuro-cpu", KernelSHA256: "cpu-60", AgentSHA256: "agent-1"},
				{Name: "mine", Release: 2, Manifest: "sha256:m2", Publisher: mine.Public().ID, Kernel: "6.18.71-scuro-cpu", KernelSHA256: "cpu-71", AgentSHA256: "agent-2"},
				{Name: "broken", Error: "bad signature"},
				{Name: "imported", Boot: "disk", Publisher: mine.Public().ID},
			}}, nil
		case helperipc.OpVaults:
			return &helperipc.Response{Vaults: []helperipc.VaultInfo{
				{Name: "sealed", Mode: helperipc.VaultSealed, Boot: &vaultbackup.Boot{Image: "debian", ManifestDigest: "sha256:d6", Cmdline: "ro scuro.kernel_sha256=gpu-60 scuro.volumes=nv-old:/driver,models:/models"}},
				{Name: "moved", Mode: helperipc.VaultSealed, Boot: &vaultbackup.Boot{Image: "debian", ManifestDigest: "sha256:d6"},
					Upgrade: helperipc.VaultUpgradeReady, UpgradeBoot: &vaultbackup.Boot{Image: "debian", ManifestDigest: "sha256:d7"}},
				{Name: "new", Mode: helperipc.VaultSealed},
				{Name: "empty", Mode: helperipc.VaultSealed, Empty: true, Boot: &vaultbackup.Boot{Image: "debian", ManifestDigest: "sha256:d6"}},
				{Name: "unused", Mode: helperipc.VaultSealed, Empty: true, Boot: &vaultbackup.Boot{Image: "debian", ManifestDigest: "sha256:d6"}},
				{Name: "archive", Mode: helperipc.VaultSealed, MiB: 2, Boot: &vaultbackup.Boot{Image: "debian", ManifestDigest: "sha256:d6"}},
			}}, nil
		case helperipc.OpList:
			return &helperipc.Response{VMs: []helperipc.VMInfo{
				{Name: "web", Image: "debian", Definition: "1", State: helperipc.StateRunning, Manifest: "sha256:d6", KernelSHA256: "cpu-60"},
				{Name: "sealed", Image: "debian", Definition: "2", State: helperipc.StateStopped},
				{Name: "moved", Image: "debian", Definition: "3", State: helperipc.StateStopped},
				{Name: "new", Image: "debian", Definition: "4", State: helperipc.StateStopped},
				{Name: "empty", Image: "debian", Definition: "5", State: helperipc.StateStopped},
				{Name: "once", Image: "debian", OwnerUID: &uid, State: helperipc.StateRunning, Manifest: "sha256:d7"},
				{Name: "theirs", Image: "debian", OwnerUID: &stranger, State: helperipc.StateRunning, Manifest: "sha256:d6"},
			}}, nil
		case helperipc.OpPolicies:
			if kernel, ok := kernels[req.Name]; ok {
				text := fmt.Sprintf(`{"version":1,"name":%q,"image":{"min_tier":"native"},"boot":{"kernel":%q},"gpu":{"mode":"none"},"resources":{"vcpus":1,"memory_mib":512}}`, req.Name, kernel)
				return &helperipc.Response{Policies: []helperipc.VMPolicy{{Name: req.Name, Text: text}}}, nil
			}
			return &helperipc.Response{}, nil
		}
		t.Errorf("unexpected request %q", req.Op)
		return nil, errors.New("unexpected")
	}
	return UpgradeDeps{
		Be: be, Source: true, Specs: []string{"mine"}, ReleaseDirs: []string{release, filepath.Join(release, "none")}, KeyDir: keyDir, Agent: "agent-2",
		Selected: func(kind string) (*kernelstore.Info, error) {
			if kind == "gpu" {
				return &kernelstore.Info{Manifest: kernelstore.Manifest{Kind: "gpu", Version: "6.18.60-scuro-gpu", KernelSHA256: "gpu-60", Release: 3}, KeyID: mine.Public().ID}, nil
			}
			return &kernelstore.Info{Manifest: kernelstore.Manifest{Kind: "cpu", Version: "6.18.60-scuro-cpu", KernelSHA256: "cpu-60", Release: 1}, KeyID: scuro.Public().ID}, nil
		},
		Bundle: func(kind, path string) (*kernelstore.Info, error) {
			if path != filepath.Join(release, "cpu.tar") {
				return nil, os.ErrNotExist
			}
			return &kernelstore.Info{Manifest: kernelstore.Manifest{Kind: "cpu", Architecture: runtime.GOARCH, Version: "6.18.71-scuro-cpu", KernelSHA256: "cpu-71", Release: 2}, KeyID: scuro.Public().ID}, nil
		},
		News: func(kind string, k *kernelstore.Info, offline bool) KernelNews {
			if kind == "cpu" {
				t.Error("the package has the CPU kernel, so nothing else is asked")
			}
			return KernelNews{Version: "6.18.60", Retained: true, Buildable: true}
		},
		Volumes: func() []DriverVolume {
			return []DriverVolume{
				{Name: "nv-old", Vendor: "nvidia", Version: "595.80", KernelSHA256: "gpu-60"},
				{Name: "nv-new", Vendor: "nvidia", Version: DefaultNvidiaDriver, Revision: DriverRevision, KernelSHA256: "gpu-60"},
				{Name: "nv-other", Vendor: "nvidia", Version: "610.1", KernelSHA256: "gpu-50"},
			}
		},
		ImageKeys: func() ([]imagesig.PublicKey, error) {
			return []imagesig.PublicKey{mine.Public(), scuro.Public()}, nil
		},
		ReleaseKeys: func(bool) string { return scuro.Public().ID },
		Programs: func(Backend) []upgrade.Program {
			return []upgrade.Program{{Name: "router", Running: "v1", Installed: "v1"}}
		},
	}
}

// A package can hold kernels for other computers. The newest one that this host
// can boot counts, in whatever order they are found.
func TestKernelsForOtherComputers(t *testing.T) {
	kernels := map[string]kernelstore.Manifest{
		"native":  {Architecture: runtime.GOARCH, Version: "6.18.71-scuro-cpu", Release: 3},
		"foreign": {Architecture: "other64", Version: "6.18.80-scuro-cpu", Release: 4},
	}
	for name, c := range map[string]struct {
		dirs    []string
		release uint64
		says    string
	}{
		"foreign first": {[]string{"foreign", "native"}, 3, ""},
		"native first":  {[]string{"native", "foreign"}, 3, ""},
		"only foreign":  {[]string{"foreign"}, 0, "is for other64"},
	} {
		d := upgradeHost(t)
		d.ReleaseDirs = c.dirs
		scuro := d.ReleaseKeys(true)
		d.Bundle = func(kind, path string) (*kernelstore.Info, error) {
			m, ok := kernels[filepath.Dir(path)]
			if !ok || kind != "cpu" {
				return nil, os.ErrNotExist
			}
			return &kernelstore.Info{Manifest: m, KeyID: scuro}, nil
		}
		d.News = func(string, *kernelstore.Info, bool) KernelNews { return KernelNews{Version: "6.18.60"} }
		f, err := ReadUpgradeFacts(d)
		if err != nil {
			t.Fatal(err)
		}
		if c.release == 0 {
			if f.CPU.Package != nil || f.KernelBundles["cpu"] != "" {
				t.Errorf("%s: %+v, %v", name, f.CPU.Package, f.KernelBundles)
			}
		} else if f.CPU.Package == nil || f.CPU.Package.Release != c.release || f.KernelBundles["cpu"] != "native/cpu.tar" {
			t.Errorf("%s: %+v, %v", name, f.CPU.Package, f.KernelBundles)
		}
		plan := upgrade.Make(f.Facts, upgrade.Options{Only: []upgrade.Component{upgrade.Kernel}})
		note := ""
		for _, i := range plan.Items {
			if i.Component == upgrade.Kernel {
				note = i.Note
			}
		}
		if !strings.Contains(note, c.says) || c.says == "" && note != "" {
			t.Errorf("%s: %q", name, note)
		}
	}
}

func TestReadUpgradeFacts(t *testing.T) {
	d := upgradeHost(t)
	f, err := ReadUpgradeFacts(d)
	if err != nil {
		t.Fatal(err)
	}
	if k := f.CPU; !k.Scuro || k.Local || k.Package == nil || k.Package.Release != 2 || f.KernelBundles["cpu"] != filepath.Join(d.ReleaseDirs[0], "cpu.tar") {
		t.Errorf("CPU kernel %+v %v", k, f.KernelBundles)
	}
	if k := f.GPU; !k.Local || k.Package != nil || !k.Retained {
		t.Errorf("GPU kernel %+v", k)
	}
	if want := (upgrade.DriverFacts{Version: DefaultNvidiaDriver, Other: "610.1", Default: DefaultNvidiaDriver}); f.Driver != want {
		t.Errorf("driver %+v", f.Driver)
	}
	images := map[string]upgrade.Image{}
	for _, im := range f.Images {
		images[im.Name] = im
	}
	if im := images["debian"]; !im.Scuro || im.Package == nil || im.Package.Release != 8 || im.KernelKind != "cpu" || f.ImageBundles["debian"] != filepath.Join(d.ReleaseDirs[0], "debian") {
		t.Errorf("debian %+v", im)
	}
	if im := images["mine"]; !im.Local || !im.Spec || im.Package != nil {
		t.Errorf("mine %+v", im)
	}
	if im := images["broken"]; im.Local || im.Scuro || im.Problem == "" {
		t.Errorf("broken %+v", im)
	}
	if !images["imported"].Disk {
		t.Error("an imported disk is not marked")
	}
	if f.ImageBundles["stranger"] != "" {
		t.Error("an image from an unknown publisher was accepted")
	}
	machines := map[string]upgrade.Machine{}
	for _, m := range f.Machines {
		machines[m.Name] = m
	}
	if len(machines) != 6 {
		t.Errorf("machines %+v", f.Machines)
	}
	if m := machines["web"]; !m.Running || !m.Saved || m.Sealed || m.Manifest != "sha256:d6" {
		t.Errorf("web %+v", m)
	}
	if m := machines["sealed"]; !m.Sealed || m.Running || m.Manifest != "sha256:d6" || m.KernelSHA256 != "gpu-60" || m.KernelKind != "gpu" || !m.PicksDriver || !m.NewerDriver {
		t.Errorf("sealed %+v", m)
	}
	if m := machines["moved"]; !m.Sealed || !m.Unfinished || m.Manifest != "sha256:d7" {
		t.Errorf("a vault that is ready for a new boot is judged by it: %+v", m)
	}
	if m := machines["empty"]; m.Sealed || m.Problem != "" {
		t.Errorf("a vault without a key needs no move: %+v", m)
	}
	if m := machines["new"]; m.Sealed {
		t.Errorf("a vault that never started has no boot to move: %+v", m)
	}
	if m := machines["once"]; m.Saved || !m.Running {
		t.Errorf("once %+v", m)
	}

	if len(f.Vaults) != 1 || f.Vaults[0] != (upgrade.Vault{Name: "archive", Image: "debian"}) || f.VaultBytes["archive"] != 2<<20 {
		t.Errorf("vaults without a VM: %+v %v", f.Vaults, f.VaultBytes)
	}

	// The facts give the plan of a package upgrade.
	p := upgrade.Make(f.Facts, upgrade.Options{Restart: true})
	for _, want := range []struct {
		part   upgrade.Component
		name   string
		action upgrade.Action
	}{
		{upgrade.Kernel, "cpu", upgrade.Install}, {upgrade.Images, "debian", upgrade.Install}, {upgrade.Images, "mine", upgrade.NoAction}, // it has the kernel of the package already

		{upgrade.GPU, "gpu", upgrade.NoAction}, {upgrade.GPU, "driver", upgrade.NoAction},
		{upgrade.Machines, "web", upgrade.Restart}, {upgrade.Machines, "sealed", upgrade.UpgradeVault}, {upgrade.Machines, "new", upgrade.NoAction},
		{upgrade.Machines, "once", upgrade.Manual}, {upgrade.Machines, "moved", upgrade.Manual}, // its last move is not finished
	} {
		if i, ok := p.Find(want.part, want.name); !ok || i.Action != want.action {
			t.Errorf("%s: %+v, want %s", want.name, i, want.action)
		}
	}
}

// A policy that cannot be read hides what the machine needs, so its machine is
// left to the user.
func TestMachineWithoutAReadablePolicy(t *testing.T) {
	d := upgradeHost(t)
	be := d.Be
	d.Be = func(req helperipc.Request) (*helperipc.Response, error) {
		if req.Op == helperipc.OpPolicies {
			return nil, errors.New("too long")
		}
		return be(req)
	}
	f, err := ReadUpgradeFacts(d)
	if err != nil {
		t.Fatal(err)
	}
	if i, _ := upgrade.Make(f.Facts, upgrade.Options{Restart: true}).Find(upgrade.Machines, "web"); i.Action != upgrade.Manual || i.Note == "" {
		t.Errorf("%+v", i)
	}
}

func TestReadUpgradeFactsReportsAMissingRouter(t *testing.T) {
	d := upgradeHost(t)
	d.Be = func(helperipc.Request) (*helperipc.Response, error) { return nil, errors.New("no router") }
	if _, err := ReadUpgradeFacts(d); err == nil {
		t.Fatal("no error")
	}
}

func TestDoctorNamesPartsThatAreOutOfDate(t *testing.T) {
	f, err := ReadUpgradeFacts(upgradeHost(t))
	if err != nil {
		t.Fatal(err)
	}
	got := outdatedFindings(upgrade.Make(f.Facts, upgrade.Options{}))
	if len(got) != 1 || got[0].Level != doctor.Warn || got[0].Msg != "6 components are out of date: CPU Kernel, Image debian, VM web, VM sealed, and 2 more" || !strings.Contains(got[0].Hint, "scuro upgrade") {
		t.Errorf("%+v", got)
	}
	if got := outdatedFindings(upgrade.Plan{}); len(got) != 1 || got[0].Level != doctor.OK {
		t.Errorf("%+v", got)
	}
}
