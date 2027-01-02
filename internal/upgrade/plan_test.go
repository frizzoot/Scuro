package upgrade

import (
	"slices"
	"strings"
	"testing"
)

const (
	oldAgent = "agent-1"
	newAgent = "agent-2"
)

// current is a host where every component is up to date: kernels and images that
// were built on it, a GPU and two running machines.
func current() Facts {
	return Facts{
		Agent:  newAgent,
		Source: true,
		CPU:    KernelFacts{Selected: true, Version: "6.18.71-scuro-cpu", SHA256: "cpu-71", Release: 4, Publisher: "me", Local: true, Buildable: true, Retained: true, NewerVersion: "6.18.71"},
		GPU:    KernelFacts{Selected: true, Version: "6.18.71-scuro-gpu", SHA256: "gpu-71", Release: 2, Publisher: "me", Local: true, Buildable: true, Retained: true, NewerVersion: "6.18.71"},
		Driver: DriverFacts{Version: "595.112.07", Default: "595.112.07"},
		Images: []Image{{
			Name: "debian", Release: 7, Manifest: "debian-7", Publisher: "me", Local: true, Spec: true, Agent: newAgent,
			KernelKind: "cpu", KernelVersion: "6.18.71-scuro-cpu", KernelSHA256: "cpu-71",
		}},
		Machines: []Machine{
			{Name: "web", Image: "debian", Running: true, Saved: true, Manifest: "debian-7", KernelSHA256: "cpu-71"},
			{Name: "gpu", Image: "debian", Running: true, Saved: true, Manifest: "debian-7", KernelKind: "gpu", KernelSHA256: "gpu-71"},
		},
	}
}

func item(t *testing.T, p Plan, part Component, name string) Item {
	t.Helper()
	i, ok := p.Find(part, name)
	if !ok {
		t.Fatalf("no %s %s in %+v", part, name, p.Items)
	}
	return i
}

func TestNothingToDoOnACurrentHost(t *testing.T) {
	p := Make(current(), Options{Restart: true})
	if p.Outdated() != 0 || len(p.Ready()) != 0 {
		t.Fatalf("%+v", p.Items)
	}
	for _, i := range p.Items {
		if i.Action != NoAction || i.State != Current {
			t.Errorf("%+v", i)
		}
	}
}

func TestNewCPUKernelBringsItsImagesAndMachines(t *testing.T) {
	f := current()
	f.CPU.Newer, f.CPU.NewerVersion = "Linux 6.18.72 replaces 6.18.71", "6.18.72"
	p := Make(f, Options{Restart: true})
	if i := item(t, p, Kernel, "cpu"); i.Action != Rebuild || i.Available != "6.18.72" {
		t.Errorf("kernel %+v", i)
	}
	if i := item(t, p, Images, "debian"); i.Action != Rebuild || i.Reason != "Contains an outdated CPU kernel" {
		t.Errorf("image %+v", i)
	}
	if i := item(t, p, Machines, "web"); i.Action != Restart || !i.Ready() {
		t.Errorf("machine %+v", i)
	}
	if i := item(t, p, GPU, "gpu"); i.State != Current {
		t.Errorf("GPU kernel %+v", i)
	}
}

func TestOnlyChoosesPartsWithoutTheirDependents(t *testing.T) {
	f := current()
	f.CPU.Newer = "Linux 6.18.72 replaces 6.18.71"
	p := Make(f, Options{Only: []Component{Images}, Restart: true})
	if len(p.Items) != 1 || p.Items[0].State != Current {
		t.Fatalf("the image follows a kernel that this run does not change: %+v", p.Items)
	}
	p = Make(f, Options{Only: []Component{Kernel}})
	if len(p.Items) != 1 || !p.Items[0].Ready() {
		t.Fatalf("%+v", p.Items)
	}
}

func TestImageIsComparedByAgentAndKernel(t *testing.T) {
	for name, c := range map[string]struct {
		edit   func(*Facts)
		reason string
	}{
		"other agent":        {func(f *Facts) { f.Images[0].Agent = oldAgent }, "Contains an outdated guest agent"},
		"no agent record":    {func(f *Facts) { f.Images[0].Agent = "" }, "Contains an outdated guest agent"},
		"unknown host agent": {func(f *Facts) { f.Agent = "" }, ""},
		"older kernel": {func(f *Facts) {
			f.Images[0].KernelSHA256, f.Images[0].KernelVersion = "cpu-60", "6.18.60-scuro-cpu"
		}, "Contains an outdated CPU kernel"},
		"other options": {func(f *Facts) { f.Images[0].KernelSHA256 = "cpu-71-b" }, "Contains an outdated CPU kernel"},
		"newer kernel": {func(f *Facts) {
			f.Images[0].KernelSHA256, f.Images[0].KernelVersion = "cpu-80", "6.18.80-scuro-cpu"
		}, ""},
		"custom kernel": {func(f *Facts) {
			f.Images[0].KernelSHA256, f.Images[0].KernelVersion, f.Images[0].KernelKind = "mine", "6.12.1", ""
		}, ""},
		"both": {func(f *Facts) {
			f.Images[0].Agent, f.Images[0].KernelSHA256, f.Images[0].KernelVersion = oldAgent, "cpu-60", "6.18.60-scuro-cpu"
		}, "Contains an outdated CPU kernel and guest agent"},
	} {
		f := current()
		c.edit(&f)
		i := item(t, Make(f, Options{}), Images, "debian")
		if i.Reason != c.reason || (i.State == Outdated) != (c.reason != "") {
			t.Errorf("%s: %+v", name, i)
		}
	}
}

func TestPackagedPartsStayWithTheirPublisher(t *testing.T) {
	f := current()
	f.CPU = KernelFacts{Selected: true, Version: "6.18.60-scuro-cpu", SHA256: "cpu-60", Release: 1, Publisher: "scuro", Scuro: true, Buildable: true,
		Package: &Build{Release: 2, Version: "6.18.71-scuro-cpu", Publisher: "scuro"}, Newer: "Linux 6.18.80 replaces 6.18.60"}
	f.Images[0].Publisher, f.Images[0].Local, f.Images[0].Scuro = "scuro", false, true
	f.Images[0].Agent, f.Images[0].KernelSHA256 = oldAgent, "cpu-60"
	f.Images[0].Package = &Build{Release: 8, Publisher: "scuro"}
	p := Make(f, Options{Restart: true})
	if i := item(t, p, Kernel, "cpu"); i.Action != Install || i.Available != "6.18.71-scuro-cpu" {
		t.Errorf("kernel %+v", i)
	}
	if i := item(t, p, Images, "debian"); i.Action != Install || i.Available != "Release 8" {
		t.Errorf("image %+v", i)
	}

	// After the install nothing is left, even with a newer kernel at kernel.org.
	f.CPU.Release, f.CPU.SHA256 = 2, "cpu-71"
	f.Images[0].Release, f.Images[0].Manifest = 8, "debian-8"
	f.Machines = nil
	if p := Make(f, Options{}); p.Outdated() != 0 {
		t.Errorf("%+v", p.Items)
	}

	// Components that were built here do not change to the package's publisher.
	f = current()
	f.CPU.Package = &Build{Release: 9, Version: "6.18.90-scuro-cpu", Publisher: "scuro"}
	f.Images[0].Package = &Build{Release: 9, Publisher: "scuro"}
	if p := Make(f, Options{}); p.Outdated() != 0 {
		t.Errorf("%+v", p.Items)
	}
}

func TestScuroPartsAreBuiltHereWithoutAPackage(t *testing.T) {
	f := current()
	f.CPU.Local, f.CPU.Scuro, f.CPU.Newer = false, true, "Linux 6.18.72 replaces 6.18.71"
	f.Images[0].Local, f.Images[0].Scuro = false, true
	p := Make(f, Options{Restart: true})
	if i := item(t, p, Kernel, "cpu"); i.Action != Rebuild {
		t.Errorf("kernel %+v", i)
	}
	if i := item(t, p, Images, "debian"); i.Action != Rebuild {
		t.Errorf("image %+v", i)
	}
}

func TestOtherPublishersAreOnlyListed(t *testing.T) {
	f := current()
	f.CPU.Local, f.CPU.Newer = false, "Linux 6.18.72 replaces 6.18.71"
	f.Images[0].Local, f.Images[0].Agent = false, oldAgent
	p := Make(f, Options{Restart: true})
	for _, i := range []Item{item(t, p, Kernel, "cpu"), item(t, p, Images, "debian")} {
		if i.State != Outdated || i.Action != Manual || i.Ready() || i.Note == "" {
			t.Errorf("%+v", i)
		}
	}
	if i := item(t, p, Machines, "web"); i.State != Current {
		t.Errorf("a machine follows an image that does not change: %+v", i)
	}
}

func TestImagesThatCannotBeBuiltSayWhy(t *testing.T) {
	f := current()
	f.Images[0].Agent = oldAgent
	f.Source = false
	if i := item(t, Make(f, Options{}), Images, "debian"); i.Action != Manual || !strings.Contains(i.Note, "-root DIR") {
		t.Errorf("%+v", i)
	}
	f.Source, f.Images[0].Spec = true, false
	if i := item(t, Make(f, Options{}), Images, "debian"); i.Action != Manual || !strings.Contains(i.Note, "no build file") {
		t.Errorf("%+v", i)
	}
	f.Images[0].Disk = true
	if i := item(t, Make(f, Options{}), Images, "debian"); i.State != Unknown || i.Action != NoAction {
		t.Errorf("%+v", i)
	}
}

func TestPoliciesThatPinPartsKeepThem(t *testing.T) {
	f := current()
	f.Images[0].Agent = oldAgent
	f.Machines[0].Pins = []string{"debian-7"}
	p := Make(f, Options{Restart: true})
	if i := item(t, p, Images, "debian"); i.Action != Manual || !strings.Contains(i.Note, "web allows only") {
		t.Errorf("%+v", i)
	}
	if i := item(t, p, Machines, "web"); i.State != Current {
		t.Errorf("%+v", i)
	}
	// The package has a new build: the plan names it, and a policy that
	// allows it too does not hold the image back.
	f = current()
	f.Images[0].Package = &Build{Release: 8, Publisher: f.Images[0].Publisher, Manifest: "debian-8"}
	f.Machines[0].Pins = []string{"debian-7"}
	if i := item(t, Make(f, Options{Restart: true}), Images, "debian"); i.Action != Manual || !strings.Contains(i.Note, "Add debian-8 to image.digests") {
		t.Errorf("%+v", i)
	}
	f.Machines[0].Pins = []string{"debian-7", "debian-8"}
	if i := item(t, Make(f, Options{Restart: true}), Images, "debian"); i.Action != Install {
		t.Errorf("%+v", i)
	}
	f = current()
	f.GPU.Newer = "Linux 6.18.72 replaces 6.18.71"
	f.Machines[1].NamedDriver = true
	p = Make(f, Options{Restart: true})
	for _, name := range []string{"gpu", "driver"} {
		if i := item(t, p, GPU, name); i.State != Outdated || i.Action != Manual {
			t.Errorf("%+v", i)
		}
	}
	if i := item(t, p, Machines, "gpu"); i.State != Current {
		t.Errorf("%+v", i)
	}
}

func TestARunningSealedMachineHoldsItsImageBack(t *testing.T) {
	f := current()
	f.Images[0].Agent = oldAgent
	f.Machines[0].Sealed = true
	p := Make(f, Options{})
	if i := item(t, p, Images, "debian"); i.Ready() || !slices.Equal(i.WaitsFor, []string{"web"}) {
		t.Errorf("image %+v", i)
	}
	if i := item(t, p, Machines, "web"); i.State != Current {
		t.Errorf("machine %+v", i)
	}

	p = Make(f, Options{Restart: true})
	if i := item(t, p, Images, "debian"); !i.Ready() {
		t.Errorf("image %+v", i)
	}
	if i := item(t, p, Machines, "web"); i.Action != UpgradeVault || !i.Ready() {
		t.Errorf("machine %+v", i)
	}

	// A stopped one does not: its vault moves right after the image.
	f.Machines[0].Running = false
	p = Make(f, Options{})
	if i := item(t, p, Images, "debian"); !i.Ready() {
		t.Errorf("image %+v", i)
	}
	if i := item(t, p, Machines, "web"); i.Action != UpgradeVault || !i.Ready() {
		t.Errorf("machine %+v", i)
	}
}

func TestAVMThatCannotStopHoldsItsImageBack(t *testing.T) {
	for name, edit := range map[string]func(*Machine){
		"paused":    func(m *Machine) { m.Paused = true },
		"not saved": func(m *Machine) { m.Saved = false },
		"problem":   func(m *Machine) { m.Problem = "Its policy cannot be read" },
	} {
		f := current()
		f.Images[0].Agent = oldAgent
		f.Machines[0].Sealed = true
		edit(&f.Machines[0])
		p := Make(f, Options{Restart: true})
		if i := item(t, p, Images, "debian"); i.Ready() || !slices.Equal(i.WaitsFor, []string{"web"}) {
			t.Errorf("%s: %+v", name, i)
		}
	}
	// Without a vault, its next start uses the new image.
	f := current()
	f.Images[0].Agent = oldAgent
	f.Machines[0].Paused = true
	p := Make(f, Options{Restart: true})
	if i := item(t, p, Images, "debian"); !i.Ready() {
		t.Errorf("%+v", i)
	}
	if i := item(t, p, Machines, "web"); i.Action != Manual || !strings.Contains(i.Note, "paused") {
		t.Errorf("%+v", i)
	}
}

func TestAnImageNamesTheVaultsThatStayBehind(t *testing.T) {
	f := current()
	f.Images[0].Agent = oldAgent
	f.Vaults = []Vault{{Name: "archive", Image: "debian"}, {Name: "other", Image: "mine"}}
	f.Machines[0].Sealed, f.Machines[0].Running = true, false
	if i := item(t, Make(f, Options{}), Images, "debian"); !i.Ready() || !strings.Contains(i.Note, "the vaults of archive, which have no saved VM") {
		t.Errorf("%+v", i)
	}
	if i := item(t, Make(f, Options{Only: []Component{Images}}), Images, "debian"); !i.Ready() || !strings.Contains(i.Note, "the vaults of web. Run") || !strings.Contains(i.Note, "the vaults of archive, which") {
		t.Errorf("%+v", i)
	}
	// A running one is not stopped by -only images, even with -restart.
	f.Machines[0].Running = true
	if i := item(t, Make(f, Options{Only: []Component{Images}, Restart: true}), Images, "debian"); i.Ready() {
		t.Errorf("%+v", i)
	}
}

// A vault that waits for the first start of its new boot can finish as long as
// the image is the one it was moved to. With a newer image, that start would be
// refused, and the vault has to move again.
func TestUnfinishedVaultUpgrade(t *testing.T) {
	f := current()
	f.Images[0].Agent = oldAgent
	m := &f.Machines[0]
	m.Sealed, m.Running, m.Unfinished = true, false, true
	p := Make(f, Options{})
	if i := item(t, p, Images, "debian"); !i.Ready() || !strings.Contains(i.Note, "upgrade of web is not finished. Start and stop") || strings.Contains(i.Note, "skips") {
		t.Errorf("%+v", i)
	}
	if i := item(t, p, Machines, "web"); i.Action != Manual || !strings.Contains(i.Note, "Start this VM once") || i.Command != "" {
		t.Errorf("%+v", i)
	}
	m.Manifest = "debian-6"
	p = Make(f, Options{})
	if i := item(t, p, Images, "debian"); !i.Ready() || !strings.Contains(i.Note, "the vaults of web. Run scuro vault upgrade") || strings.Contains(i.Note, "Start and stop") {
		t.Errorf("replaced image: %+v", i)
	}
	if i := item(t, p, Machines, "web"); i.Action != Manual || strings.Contains(i.Note, "Start this VM") || i.Command != "scuro vault upgrade web" {
		t.Errorf("replaced image: %+v", i)
	}
}

func TestMachinesOnOldParts(t *testing.T) {
	for name, c := range map[string]struct {
		edit   func(*Machine)
		action Action
		wait   bool
	}{
		"current":            {func(m *Machine) {}, NoAction, false},
		"older image":        {func(m *Machine) { m.Manifest = "debian-6" }, Restart, true},
		"stopped":            {func(m *Machine) { m.Manifest, m.Running = "debian-6", false }, NoAction, false},
		"stopped and sealed": {func(m *Machine) { m.Manifest, m.Running, m.Sealed = "debian-6", false, true }, UpgradeVault, false},
		"running and sealed": {func(m *Machine) { m.Manifest, m.Sealed = "debian-6", true }, UpgradeVault, true},
		"older GPU kernel":   {func(m *Machine) { m.KernelKind, m.KernelSHA256 = "gpu", "gpu-60" }, Restart, true},
		"older driver":       {func(m *Machine) { m.NewerDriver = true }, Restart, true},
		"not saved":          {func(m *Machine) { m.Manifest, m.Saved = "debian-6", false }, Manual, false},
		"broken vault":       {func(m *Machine) { m.Manifest, m.Sealed, m.Problem = "debian-6", true, "No record" }, Manual, false},
		"no boot facts":      {func(m *Machine) { m.Manifest, m.KernelSHA256 = "", "" }, NoAction, false},
		"unknown image":      {func(m *Machine) { m.Image, m.Manifest = "gone", "gone-1" }, NoAction, false},
	} {
		f := current()
		c.edit(&f.Machines[0])
		i := item(t, Make(f, Options{}), Machines, "web")
		if i.Action != c.action || i.NeedsRestart != c.wait {
			t.Errorf("%s: %+v", name, i)
		}
		if c.wait {
			if i := item(t, Make(f, Options{Restart: true}), Machines, "web"); !i.Ready() {
				t.Errorf("%s with -restart: %+v", name, i)
			}
		}
	}
}

func TestGPUParts(t *testing.T) {
	for name, c := range map[string]struct {
		edit           func(*Facts)
		kernel, driver State
		action         Action // of the driver
	}{
		"newer kernel":            {func(f *Facts) { f.GPU.Newer = "The gpu kernel options changed" }, Outdated, Outdated, Rebuild},
		"newer driver":            {func(f *Facts) { f.Driver.Version = "595.80" }, Current, Outdated, Rebuild},
		"own newer driver":        {func(f *Facts) { f.Driver.Version = "610.10" }, Current, Current, NoAction},
		"newer Scuro files":       {func(f *Facts) { f.Driver.OldFiles = true }, Current, Outdated, Rebuild},
		"no fitting driver":       {func(f *Facts) { f.Driver.Version, f.Driver.Other = "", "595.112.07" }, Current, Outdated, Rebuild},
		"build directory is gone": {func(f *Facts) { f.Driver.Version, f.GPU.Retained = "595.80", false }, Outdated, Outdated, Rebuild},
		"unverified kernel":       {func(f *Facts) { f.GPU.Problem = "bad signature" }, Unknown, Unknown, NoAction},
		"offline":                 {func(f *Facts) { f.GPU.Unchecked = "Not checked" }, Unknown, Current, NoAction},
	} {
		f := current()
		c.edit(&f)
		p := Make(f, Options{})
		k, d := item(t, p, GPU, "gpu"), item(t, p, GPU, "driver")
		if k.State != c.kernel || d.State != c.driver || d.Action != c.action {
			t.Errorf("%s: kernel %+v driver %+v", name, k, d)
		}
	}
	// A VM on a driver volume that the host picked moves in the same run.
	f := current()
	f.Driver.OldFiles = true
	f.Machines[1].PicksDriver = true
	p := Make(f, Options{Restart: true})
	if i := item(t, p, Machines, "gpu"); i.Action != Restart || i.Reason != "Uses an outdated GPU driver" {
		t.Errorf("a VM on the driver: %+v", i)
	}
	if i := item(t, p, Machines, "web"); i.Action != NoAction {
		t.Errorf("a VM without the driver: %+v", i)
	}
	if i := item(t, Make(f, Options{Restart: true, Only: []Component{Machines}}), Machines, "gpu"); i.Action != NoAction {
		t.Errorf("a VM without a new driver: %+v", i)
	}
	f = current()
	f.GPU, f.Driver = KernelFacts{}, DriverFacts{Other: "595.80", Default: "595.112.07"}
	if _, ok := Make(f, Options{}).Find(GPU, "driver"); ok {
		t.Error("a host without a GPU kernel has a GPU component")
	}
}

func TestMissingCPUKernel(t *testing.T) {
	f := current()
	f.CPU = KernelFacts{Buildable: true, NewerVersion: "6.18.72"}
	if i := item(t, Make(f, Options{}), Kernel, "cpu"); i.Action != Rebuild {
		t.Errorf("%+v", i)
	}
	f.CPU.Package = &Build{Release: 1, Version: "6.18.71-scuro-cpu", Publisher: "scuro"}
	if i := item(t, Make(f, Options{}), Kernel, "cpu"); i.Action != Install {
		t.Errorf("%+v", i)
	}
	f.CPU = KernelFacts{}
	if i := item(t, Make(f, Options{}), Kernel, "cpu"); i.Action != Manual {
		t.Errorf("%+v", i)
	}
}

func TestProgramsAreOnlyReported(t *testing.T) {
	f := current()
	f.Programs = []Program{{Name: "Router", Running: "v1", Installed: "v2", Differs: true}, {Name: "Helper", Running: "v2", Installed: "v2"}}
	p := Make(f, Options{})
	if i := item(t, p, Programs, "Router"); i.Action != Manual || i.Command == "" {
		t.Errorf("%+v", i)
	}
	if i := item(t, p, Programs, "Helper"); i.State != Current {
		t.Errorf("%+v", i)
	}
}

// TestASecondRunIsDone applies what the plan says and plans again: whatever
// was out of date, one run is enough.
func TestASecondRunIsDone(t *testing.T) {
	f := current()
	f.CPU.Newer, f.CPU.NewerVersion = "new", "6.18.72"
	f.GPU.Newer, f.GPU.NewerVersion = "new", "6.18.72"
	f.Images[0].Agent = oldAgent
	f.Machines[0].Sealed = true
	p := Make(f, Options{Restart: true})
	if n := len(p.Ready()); n != 6 {
		t.Fatalf("%d steps: %+v", n, p.Items)
	}
	f.CPU.Newer, f.CPU.Version, f.CPU.SHA256 = "", "6.18.72-scuro-cpu", "cpu-72"
	f.GPU.Newer, f.GPU.Version, f.GPU.SHA256 = "", "6.18.72-scuro-gpu", "gpu-72"
	im := &f.Images[0]
	im.Agent, im.KernelSHA256, im.KernelVersion, im.Manifest = newAgent, "cpu-72", "6.18.72-scuro-cpu", "debian-8"
	for i := range f.Machines {
		f.Machines[i].Manifest = "debian-8"
	}
	f.Machines[0].KernelSHA256, f.Machines[1].KernelSHA256 = "cpu-72", "gpu-72"
	if p := Make(f, Options{Restart: true}); p.Outdated() != 0 {
		t.Fatalf("%+v", p.Items)
	}
}
