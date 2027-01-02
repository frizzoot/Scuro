package dashboard

import (
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"scuro/internal/app"
	"scuro/internal/fit"
	"scuro/internal/helperipc"
	"scuro/internal/policy"
	"scuro/internal/term"
)

var debianImage = helperipc.ImageInfo{Name: "debian", Tier: "native", Release: 1,
	NeedsVault: true, NeedsScratch: true, NeedsSources: []string{"deb.debian.org"}, NeedsLogin: true}

// newVMModel opens the New VM screen, which comes filled in, and gives the
// VM a label of its own. The labels used here make the hostname of the same
// text.
func newVMModel(t *testing.T, name string) *dashModel {
	t.Helper()
	oldSys := app.SystemPolicyDir
	app.SystemPolicyDir = filepath.Join(t.TempDir(), "no-system-policies")
	t.Cleanup(func() { app.SystemPolicyDir = oldSys })
	m := polModel(t, polBase, "", false)
	m.stor = &app.StorageData{Images: append([]helperipc.ImageInfo{debianImage}, runImgs...),
		Cards: []helperipc.GPUCard{{Addr: "0000:01:00.0", State: helperipc.CardFree, Others: []string{"0000:01:00.1"}}}}
	m.mode = modeList
	if a := press(m, "n"); a == nil || a.Req.Op != opStorage || m.mode != modeLaunch || m.nv.sel != nvActions {
		t.Fatalf("n: %+v mode %v", a, m.mode)
	}
	if a := setLabel(t, m, name); a == nil || a.Req.Op != opPolicyScan || m.nvHost() != name {
		t.Fatalf("label %q: %q host %q", name, m.status, m.nvHost())
	}
	return m
}

// setLabel gives the VM on the form a label of its own, in place of the
// one the form suggested.
func setLabel(t *testing.T, m *dashModel, label string) *app.DashAction {
	t.Helper()
	nvRow(m, nvLabel)
	if m.mode != modeText || !strings.Contains(m.text.prompt, "Label of the new VM") {
		t.Fatalf("label row: mode %v", m.mode)
	}
	m.text.buf = nil
	a := typeText(m, label)
	if m.mode != modeLaunch || m.nv.label != label || m.nv.labelAuto {
		t.Fatalf("label %q: mode %v %q", label, m.mode, m.status)
	}
	return a
}

// blankNewVM is newVMModel with no image chosen, as when the default image
// is not installed.
func blankNewVM(t *testing.T, name string) *dashModel {
	t.Helper()
	m := newVMModel(t, name)
	m.setNVTemplate(nil)
	m.nv.image, m.nv.imageFromTemplate, m.nv.awaitImagePolicy = "", false, false
	m.nv.vaultMiB, m.nv.scratch = 0, 0
	return m
}

// nvRow selects a row of the form and presses Enter.
func nvRow(m *dashModel, row int) *app.DashAction {
	m.nv.sel = row
	return press(m, "\r")
}

// pick chooses the menu entry with this label.
func pick(t *testing.T, m *dashModel, label string) *app.DashAction {
	t.Helper()
	if m.mode != modeMenu {
		t.Fatalf("no menu open: mode %v", m.mode)
	}
	for i, it := range m.menu.items {
		if it.label == label {
			m.menu.sel = i
			return press(m, "\r")
		}
	}
	t.Fatalf("menu %q has no %q", m.menu.title, label)
	return nil
}

func TestNewVMScreenComposesThePolicy(t *testing.T) {
	writeDebianKey(t, t.TempDir())
	m := blankNewVM(t, "box")
	out := plainRender(m)
	for _, want := range []string{"NEW VM", "Label", "Hostname", "box", "Automatic, from the label", "Image", "Not Chosen", "Policy", "Resources", "Storage", "Network", "Access", "Checks", "Not Ready", "Choose the image", "Capacity Unchecked", "Create and Start", "Save Stopped", "THE POLICY"} {
		if !strings.Contains(out, want) {
			t.Errorf("form lacks %q:\n%s", want, out)
		}
	}
	if a := press(m, "y"); a != nil || !m.statusE {
		t.Fatal("started without an image")
	}
	// Compose from a blank policy even if Debian has an installed template.
	nvRow(m, nvImage)
	pick(t, m, "debian")
	nvRow(m, nvTemplate)
	pick(t, m, "Blank Policy")
	if m.nv.vaultMiB != neededVaultMiB || m.nv.scratch == 0 || !m.nvHostLogin() {
		t.Fatalf("needs not filled in: %+v", m.nv)
	}
	// The vault size is a choice, but not None for this image.
	nvRow(m, nvVault)
	for _, it := range m.menu.items {
		if it.label == "None" {
			t.Error("None offered for an image that needs a vault")
		}
	}
	pick(t, m, "8 GiB")
	nvRow(m, nvCPU)
	pick(t, m, "4")
	nvRow(m, nvInternet)
	pick(t, m, "Web Read-Only")
	m.stor.Cards = append(m.stor.Cards, helperipc.GPUCard{Addr: "0000:03:00.0", ID: "1002:73bf", State: helperipc.CardUnsupported})
	nvRow(m, nvGPU)
	for _, it := range m.menu.items {
		if it.label == "0000:03:00.0" {
			t.Error("the form offers a card that VMs cannot use")
		}
	}
	pick(t, m, "0000:01:00.0")
	out = plainRender(m)
	for _, want := range []string{"8 GiB", "Web Read-Only", "Valid", "0000:01:00.0", "Managed GPU kernel"} {
		if !strings.Contains(out, want) {
			t.Errorf("form lacks %q:\n%s", want, out)
		}
	}
	a := nvRow(m, nvStart)
	if a == nil || a.Req.Op != opNewVMStart || a.Req.Image != "debian" || a.Req.Label != "box" || !a.Local || m.mode != modeList {
		t.Fatalf("start: %+v mode %v %q", a, m.mode, m.status)
	}
	p, err := policy.Parse([]byte(a.Req.Policy))
	if err != nil {
		t.Fatal(err)
	}
	r := p.Resources
	if p.Name != "box" || r.VCPUs != 4 || r.VaultMiB != 8<<10 || r.ScratchMiB == 0 || p.GPU.Mode != policy.GPUVFIO || len(p.GPU.Devices) != 2 {
		t.Errorf("composed policy: %+v %+v", r, p.GPU)
	}
	if len(p.Network.Listen) != 1 || p.Network.Listen[0].Port != 22 {
		t.Errorf("login: %+v", p.Network.Listen)
	}
	if p.Boot.Kernel != policy.KernelGPU || p.GPU.Driver != "auto" {
		t.Fatalf("Debian GPU pairing: boot=%+v GPU=%+v", p.Boot, p.GPU)
	}
	hosts := map[string]bool{}
	for _, e := range p.Network.Egress {
		hosts[e.Host] = true
	}
	if !hosts["*"] || hosts["deb.debian.org"] { // any website, read-only, covers the sources
		t.Errorf("egress: %+v", p.Network.Egress)
	}
}

func TestNewVMShowsCapacityForCurrentForm(t *testing.T) {
	m := newVMModel(t, "box")
	nvRow(m, nvImage)
	pick(t, m, "base")
	nvRow(m, nvTemplate)
	pick(t, m, "Blank Policy")
	a := press(m, "p")
	if a == nil || a.Req.Op != helperipc.OpStartPlan || a.Req.Image != "base" {
		t.Fatalf("plan action: %+v", a)
	}
	result := dashResult{act: *a, resp: &helperipc.Response{StartPlan: &helperipc.StartPlan{
		Name: "box", Image: "base", Capacity: fit.Assessment{GuestMemoryMiB: 2048, AvailableMemoryKiB: 1 << 20, Problems: []string{"Insufficient host memory"}},
	}}}
	m.nv.memMiB = 512
	m.result(result)
	if m.nv.review {
		t.Fatal("stale start plan was shown")
	}
	if v, _, _ := m.nvValue(nvCapacity); v != "Unchecked" {
		t.Fatalf("capacity row before a check: %q", v)
	}
	m.nv.memMiB = 2048
	m.result(result)
	out := plainRender(m)
	if !strings.Contains(out, "START CAPACITY") || !strings.Contains(out, "Insufficient host memory") {
		t.Fatalf("plan view: %s", out)
	}
	press(m, "\x1b")
	if m.nv.review || m.nv.capacity != nil {
		t.Fatal("Esc did not close the start plan")
	}
	if v, _, _ := m.nvValue(nvCapacity); v != "Insufficient" {
		t.Fatalf("capacity row after a short check: %q", v)
	}
	// A check with room reads Available; any change makes it Unchecked again.
	a = nvRow(m, nvCapacity)
	if a == nil || a.Req.Op != helperipc.OpStartPlan {
		t.Fatalf("Enter on Capacity: %+v", a)
	}
	m.result(dashResult{act: *a, resp: &helperipc.Response{StartPlan: &helperipc.StartPlan{Name: "box", Image: "base"}}})
	press(m, "\x1b")
	if v, _, _ := m.nvValue(nvCapacity); v != "Available" {
		t.Fatalf("capacity row after a check with room: %q", v)
	}
	m.nv.memMiB = 4096
	if v, _, _ := m.nvValue(nvCapacity); v != "Unchecked" {
		t.Fatalf("capacity row after a change: %q", v)
	}
}

// The hostname shown is the one saved. A refresh that finds it taken, during
// the capacity review or before, never moves the VM to another hostname:
// the form says so and waits for a new choice.
func TestNewVMKeepsTheShownHostname(t *testing.T) {
	m := newVMModel(t, "box")
	nvRow(m, nvImage)
	pick(t, m, "base")
	a := press(m, "p")
	if a == nil || !strings.Contains(a.Req.Policy, `"name": "box"`) {
		t.Fatalf("plan action: %+v", a)
	}
	// Another VM takes box while the capacity check runs.
	m.polLive = append(m.polLive, helperipc.VMPolicy{Name: "box"})
	m.result(dashResult{act: *a, resp: &helperipc.Response{StartPlan: &helperipc.StartPlan{Name: "box", Image: "base"}}})
	press(m, "\x1b")
	if m.nvHost() != "box" {
		t.Fatalf("the hostname moved to %q", m.nvHost())
	}
	if v, note, style := m.nvValue(nvHostname); v != "box" || style != term.AnsiYellow || !strings.Contains(note, "Next free: box-2") {
		t.Fatalf("Hostname row: %q %q", v, note)
	}
	for _, key := range []string{"y", "s"} {
		if a := press(m, key); a != nil || !strings.Contains(m.status, "was taken since it was shown") {
			t.Fatalf("%s with a taken hostname: %+v %q", key, a, m.status)
		}
	}
	// A new choice takes the next free hostname; the check is out of date.
	nvRow(m, nvHostname)
	if string(m.text.buf) != "" {
		t.Fatalf("prompt prefilled with %q", string(m.text.buf))
	}
	typeText(m, "")
	if m.nvHost() != "box-2" {
		t.Fatalf("new choice: %q", m.nvHost())
	}
	if v, _, _ := m.nvValue(nvCapacity); v != "Unchecked" {
		t.Fatalf("capacity row after a new hostname: %q", v)
	}
	a = press(m, "y")
	if a == nil || !strings.Contains(a.Req.Policy, `"name": "box-2"`) {
		t.Fatalf("start: %+v %q", a, m.status)
	}

	// A late inventory that finds the shown hostname taken asks too.
	m = polModel(t, polBase, "", false)
	m.mode = modeList
	open := press(m, "n")
	nvRow(m, nvLabel)
	m.text.buf = nil
	typeText(m, "cache")
	if m.nvHost() != "cache" {
		t.Fatalf("hostname before the inventory: %q", m.nvHost())
	}
	m.result(dashResult{act: *open, resp: &helperipc.Response{}, stor: &app.StorageData{Images: runImgs, Vaults: []helperipc.VaultInfo{{Name: "cache", MiB: 1024}}}})
	if m.nvHost() != "cache" || !strings.Contains(m.nvBlocker(), "The hostname cache was taken since it was shown") {
		t.Fatalf("late inventory: %q %q", m.nvHost(), m.nvBlocker())
	}
	// A manual hostname stays exact, and names what took it.
	nvRow(m, nvHostname)
	typeText(m, "cache")
	if !m.nv.hostManual || m.nvHost() != "cache" || !strings.Contains(m.nvBlocker(), "A vault of an earlier VM has the hostname cache") {
		t.Fatalf("manual: %q %q", m.nvHost(), m.nvBlocker())
	}
}

func TestNewVMDebianGPURemovalClearsDriverAndKernel(t *testing.T) {
	m := newVMModel(t, "box")
	src, err := os.ReadFile("../../images/debian/policy-gpu.json")
	if err != nil {
		t.Fatal(err)
	}
	p, err := policy.Parse(src)
	if err != nil {
		t.Fatal(err)
	}
	m.polFiles[0].Text, m.polFiles[0].Pol = src, p
	nvRow(m, nvTemplate)
	pick(t, m, "debian-gpu")
	nvRow(m, nvImage)
	pick(t, m, "debian")
	nvRow(m, nvGPU)
	pick(t, m, "None")
	p, _, err = m.compose()
	if err != nil {
		t.Fatal(err)
	}
	if p.Boot.Kernel != "" || p.GPU.Driver != "" || len(p.GPU.Devices) != 0 {
		t.Fatalf("CPU-only machine retained GPU settings: boot=%+v GPU=%+v", p.Boot, p.GPU)
	}
}

func TestNewVMTemplateAndSave(t *testing.T) {
	m := newVMModel(t, "agent1")
	nvRow(m, nvTemplate)
	pick(t, m, "web")
	if m.nv.internet != "template" || m.nv.memMiB != 256 {
		t.Fatalf("template not taken: %+v", m.nv)
	}
	nvRow(m, nvImage)
	pick(t, m, "base")
	nvRow(m, nvExport)
	a := press(m, "y")
	if a == nil || a.Req.Op != opNewVMStart || !a.Local || len(a.Argv) != 3 || a.Argv[0] != "agent1.json" {
		t.Fatalf("save and start: %+v %q", a, m.status)
	}
	if !strings.Contains(a.Req.Policy, "api.example.com") || !strings.Contains(a.Req.Policy, `"agent1"`) {
		t.Errorf("the template's rules or the name are lost:\n%s", a.Req.Policy)
	}
	if !strings.Contains(string(m.polFiles[0].Text), `"name":"web"`) {
		t.Error("the template file was changed")
	}
}

func TestNewVMLabelHostnameRulesAndBlockers(t *testing.T) {
	m := polModel(t, polBase, polBase, false)
	m.mode = modeList
	press(m, "n")
	// The form comes with a label of its own.
	before := m.nv.label
	if m.mode != modeLaunch || before == "" || !m.nv.labelAuto {
		t.Fatalf("suggested label: mode %v label %q", m.mode, before)
	}
	// A label that is too long asks again with the text kept.
	nvRow(m, nvLabel)
	m.text.buf = nil
	long := strings.Repeat("a", policy.MaxLabelRunes+1)
	typeText(m, long)
	if m.mode != modeText || !m.statusE || string(m.text.buf) != long {
		t.Fatalf("bad label: mode %v status %q buf %q", m.mode, m.status, string(m.text.buf))
	}
	m.text.buf = nil
	// Empty text keeps the label.
	typeText(m, "")
	if m.mode != modeLaunch || m.nv.label != before || !m.nv.labelAuto {
		t.Errorf("empty label: mode %v label %q", m.mode, m.nv.label)
	}
	// Any label is fine; the hostname made from it skips the taken ones.
	nvRow(m, nvLabel)
	m.text.buf = nil
	typeText(m, "Web")
	if m.mode != modeLaunch || m.nv.label != "Web" || m.nvHost() != "web-2" {
		t.Fatalf("label Web: mode %v host %q", m.mode, m.nvHost())
	}
	nvRow(m, nvLabel)
	m.text.buf = nil
	typeText(m, "3D Renderer")
	if host := m.nvHost(); host != "vm-3d-renderer" {
		t.Errorf("hostname of a label starting with a digit: %q", host)
	}
	// A hostname typed in that is not valid, or is taken, asks again.
	for _, bad := range []string{"Bad Name", "web", "host"} {
		nvRow(m, nvHostname)
		m.text.buf = nil
		typeText(m, bad)
		if m.mode != modeText || !m.statusE || string(m.text.buf) != bad {
			t.Fatalf("%q: mode %v status %q buf %q", bad, m.mode, m.status, string(m.text.buf))
		}
		press(m, "\x1b")
	}
	nvRow(m, nvHostname)
	m.text.buf = nil
	typeText(m, "render-1")
	if v, note, _ := m.nvValue(nvHostname); !m.nv.hostManual || v != "render-1" || !strings.HasPrefix(note, "Manual") {
		t.Fatalf("manual hostname: %q %q", v, note)
	}
	nvRow(m, nvLabel)
	m.text.buf = nil
	typeText(m, "Other")
	if m.nvHost() != "render-1" {
		t.Error("a manual hostname must not follow the label")
	}
	// An empty answer goes back to Auto.
	nvRow(m, nvHostname)
	m.text.buf = nil
	typeText(m, "")
	if m.nv.hostManual || m.nvHost() != "other" {
		t.Fatalf("back to Auto: manual %v host %q", m.nv.hostManual, m.nvHost())
	}
	// A broken image cannot be chosen; a name taken meanwhile blocks Start.
	m = newVMModel(t, "agent1")
	nvRow(m, nvImage)
	pick(t, m, "old")
	if m.nv.image == "old" || !m.statusE {
		t.Errorf("a broken image was chosen: %+v", m.nv)
	}
	nvRow(m, nvImage)
	pick(t, m, "base")
	nvRow(m, nvHostname)
	typeText(m, "")
	m.nv.host, m.nv.hostManual = "agent1", true
	m.polLive = append(m.polLive, helperipc.VMPolicy{Name: "agent1"})
	if out := plainRender(m); !strings.Contains(out, "A VM with the hostname agent1 exists") {
		t.Errorf("hostname blocker not shown:\n%s", out)
	}
	if a := press(m, "s"); a != nil || !m.statusE {
		t.Errorf("a blocked form must not save: %+v", a)
	}
	if a := press(m, "y"); a != nil || m.mode != modeLaunch || !m.statusE {
		t.Errorf("a blocked form must not start: %+v mode %v", a, m.mode)
	}
	if press(m, "\x1b"); m.mode != modeList {
		t.Errorf("Esc: %v", m.mode)
	}
}

func TestNewVMReadOnly(t *testing.T) {
	m := polModel(t, polBase, "", false)
	m.mode, m.readOnly = modeList, true
	if press(m, "n"); m.mode == modeText || !strings.Contains(m.status, "Read-only") {
		t.Errorf("read-only mode must refuse n: mode %v %q", m.mode, m.status)
	}
}

// New VM from a policy keeps the policy's access as it is. The form shows
// what the chosen image needs, and adds it only once the user says so.
func TestNewVMFromPolicyAsksForWhatTheImageNeeds(t *testing.T) {
	writeDebianKey(t, t.TempDir())
	m := polModel(t, polBase, "", false)
	a := press(m, "r")
	m.result(dashResult{act: *a, resp: &helperipc.Response{}, stor: &app.StorageData{Images: []helperipc.ImageInfo{debianImage}}})
	typeText(m, "box")
	nvRow(m, nvImage)
	pick(t, m, "debian")
	if m.nv.vaultMiB != neededVaultMiB || m.nv.scratch == 0 {
		t.Fatalf("needs not filled in: %+v", m.nv)
	}
	p, _, err := m.compose()
	if err != nil {
		t.Fatal(err)
	}
	if app.CoversSource(p, "deb.debian.org") || slices.ContainsFunc(p.Network.Listen, app.HostSSH) {
		t.Fatalf("the template's access was widened:\n%+v", p.Network)
	}
	if v, note, _ := m.nvValue(nvSources); v != "Not Allowed" || !strings.Contains(note, "deb.debian.org") {
		t.Errorf("Image Sources: %q %q", v, note)
	}
	if v, note, _ := m.nvValue(nvLogin); v != "Off" || !strings.Contains(note, "login") {
		t.Errorf("Host SSH: %q %q", v, note)
	}
	if v, note, _ := m.nvValue(nvSettings); v != "Warning" || !strings.Contains(note, "deb.debian.org") {
		t.Errorf("Settings: %q %q", v, note)
	}
	// Each need is added by its own row.
	nvRow(m, nvSources)
	nvRow(m, nvLogin)
	if v, _, _ := m.nvValue(nvSettings); v != "Valid" || m.nvNeedsWarning() != "" {
		t.Errorf("Settings after the choices: %q %q", v, m.nvNeedsWarning())
	}
	a = press(m, "y")
	if a == nil {
		t.Fatalf("no start: %s", m.status)
	}
	p, err = policy.Parse([]byte(a.Req.Policy))
	if err != nil || p.Resources.VaultMiB != neededVaultMiB || p.Resources.ScratchMiB == 0 {
		t.Fatalf("policy: %v %+v", err, p)
	}
	if !app.CoversSource(p, "deb.debian.org") || !slices.ContainsFunc(p.Network.Listen, app.HostSSH) || !strings.Contains(a.Req.Policy, "api.example.com") {
		t.Errorf("image needs or the template's rules missing:\n%s", a.Req.Policy)
	}
}

// A blank form suggests what the image needs. An Internet choice is kept
// as it is: None makes a policy with no egress at all.
func TestNewVMInternetNoneStaysOffline(t *testing.T) {
	writeDebianKey(t, t.TempDir())
	m := newVMModel(t, "box")
	m.polFiles = nil // no debian.json: the form stays blank
	nvRow(m, nvImage)
	pick(t, m, "debian")
	p, _, err := m.compose()
	if err != nil {
		t.Fatal(err)
	}
	if !app.CoversSource(p, "deb.debian.org") || !slices.ContainsFunc(p.Network.Listen, app.HostSSH) {
		t.Fatalf("a blank form lacks the suggestions: %+v", p.Network)
	}
	if v, _, _ := m.nvValue(nvSources); v != "Allowed" {
		t.Errorf("Image Sources on a blank form: %q", v)
	}
	// The Internet row says what the policy reaches, and so does its menu.
	if v, note, _ := m.nvValue(nvInternet); v != "Package Sources Only" || !strings.Contains(note, "deb.debian.org") {
		t.Errorf("Internet on a blank form: %q %q", v, note)
	}
	nvRow(m, nvInternet)
	if got := m.menu.items[m.menu.sel].label; got != "Package Sources Only" {
		t.Errorf("Internet menu opens on %q", got)
	}
	pick(t, m, "None")
	if v, _, _ := m.nvValue(nvInternet); v != "None" {
		t.Errorf("Internet after None: %q", v)
	}
	if p, _, _ = m.compose(); len(p.Network.Egress) != 0 {
		t.Fatalf("Internet None still reaches: %+v", p.Network.Egress)
	}
	if v, _, _ := m.nvValue(nvSources); v != "Not Allowed" {
		t.Errorf("Image Sources after None: %q", v)
	}
	if v, note, style := m.nvValue(nvSettings); v != "Warning" || style != term.AnsiYellow || !strings.Contains(note, "deb.debian.org") {
		t.Errorf("Settings after None: %q %q", v, note)
	}
	// Allowing the sources adds the one read-only rule, and nothing else:
	// on the Image Sources row, or as an Internet choice.
	sourcesOnly := func(how string) {
		t.Helper()
		p, _, _ := m.compose()
		if len(p.Network.Egress) != 1 || p.Network.Egress[0].Host != "deb.debian.org" || p.Network.Egress[0].Access != policy.AccessReadOnly ||
			!slices.Equal(p.Network.Egress[0].Ports, []int{443}) {
			t.Fatalf("%s: %+v", how, p.Network.Egress)
		}
		if v, _, _ := m.nvValue(nvInternet); v != "Package Sources Only" {
			t.Errorf("%s: Internet reads %q", how, v)
		}
		if v, _, _ := m.nvValue(nvSettings); v != "Valid" {
			t.Errorf("%s: Settings reads %q", how, v)
		}
	}
	nvRow(m, nvSources)
	sourcesOnly("Image Sources row")
	nvRow(m, nvInternet)
	pick(t, m, "None")
	nvRow(m, nvInternet)
	pick(t, m, "Package Sources Only")
	sourcesOnly("Internet choice")
	// Any website, read-only, reaches them already.
	nvRow(m, nvInternet)
	pick(t, m, "Web Read-Only")
	if v, _, _ := m.nvValue(nvSources); v != "Reached" {
		t.Errorf("Image Sources with web access: %q", v)
	}
	if a := nvRow(m, nvSources); a != nil || m.nv.sourcesSet {
		t.Error("Image Sources changed while the Internet setting reaches them")
	}
	// Host SSH Off is kept, and named.
	nvRow(m, nvLogin)
	if p, _, _ = m.compose(); slices.ContainsFunc(p.Network.Listen, app.HostSSH) {
		t.Fatalf("Host SSH Off still opens port 22: %+v", p.Network.Listen)
	}
	if v, _, style := m.nvValue(nvLogin); v != "Off" || style != term.AnsiYellow {
		t.Errorf("Host SSH: %q", v)
	}
}

func writeDebianKey(t *testing.T, home string) {
	t.Helper()
	t.Setenv("HOME", home)
	dir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "id_ed25519.pub"), []byte(testKeyA+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestNewVMImageMenuFollowsName(t *testing.T) {
	m := newVMModel(t, "box")
	nvRow(m, nvImage)
	storageAction := app.DashAction{Req: helperipc.Request{Op: opStorage}, Local: true}
	m.result(dashResult{act: storageAction, stor: &app.StorageData{Images: []helperipc.ImageInfo{runImgs[0], debianImage}}})
	pick(t, m, "debian")
	if m.nv.image != "debian" {
		t.Fatalf("selected %q after refresh", m.nv.image)
	}

	nvRow(m, nvImage)
	m.result(dashResult{act: storageAction, stor: &app.StorageData{}})
	pick(t, m, "debian")
	if !m.statusE || !strings.Contains(m.status, "no longer installed") {
		t.Fatalf("missing image status %q", m.status)
	}
}

func TestNewVMTemplatePreservesSSHScope(t *testing.T) {
	m := newVMModel(t, "box")
	src := strings.Replace(polBase, `"network":{`, `"network":{"listen":[{"port":22,"from":["peer-vm"]}],`, 1)
	p, err := policy.Parse([]byte(src))
	if err != nil {
		t.Fatal(err)
	}
	m.polFiles[0].Text, m.polFiles[0].Pol = []byte(src), p
	nvRow(m, nvTemplate)
	m.polFiles = nil // the menu still shows the snapshot it opened on
	pick(t, m, "web")
	for _, want := range [][]string{{"peer-vm"}, {"peer-vm", "host"}, {"peer-vm"}} {
		p, _, err := m.compose()
		if err != nil {
			t.Fatal(err)
		}
		if len(p.Network.Listen) != 1 || !slices.Equal(p.Network.Listen[0].From, want) {
			t.Fatalf("want SSH from %v, got %+v", want, p.Network.Listen)
		}
		nvRow(m, nvLogin)
	}
}

func TestNewVMDebianWaitsForPolicyAndChecksKey(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	m := newVMModel(t, "debian-box")
	m.polFiles, m.polLoaded = nil, false
	m.stor.Images[0] = debianImage
	nvRow(m, nvImage)
	pick(t, m, "debian")
	if why := m.nvBlocker(); !strings.Contains(why, "Reading the saved policies") {
		t.Fatal(why)
	}

	text, err := os.ReadFile("../../images/debian/policy.json")
	if err != nil {
		t.Fatal(err)
	}
	p, err := policy.Parse(text)
	if err != nil {
		t.Fatal(err)
	}
	// A launch reads the file again, so it is on disk as listed.
	path := filepath.Join(t.TempDir(), "debian.json")
	if err := os.WriteFile(path, text, 0o600); err != nil {
		t.Fatal(err)
	}
	m.result(dashResult{act: app.DashAction{Req: helperipc.Request{Op: opPolicyScan}, Local: true},
		pol: []app.PolFile{{File: "debian.json", Path: path, Text: text, Pol: p}}})
	if a := nvRow(m, nvStart); a != nil || !strings.Contains(m.status, "SSH key") {
		t.Fatalf("launch without key: %+v (%s)", a, m.status)
	}
	writeDebianKey(t, home)
	a := nvRow(m, nvStart)
	if a == nil || len(a.Req.LoginKeys) != 1 || !strings.Contains(a.Done, "Log in over SSH") {
		t.Fatalf("launch with key: %+v (%s)", a, m.status)
	}
	sent, err := policy.Parse([]byte(a.Req.Policy))
	if err != nil {
		t.Fatal(err)
	}
	if sent.Name != "debian-box" || sent.Resources != p.Resources || sent.Boot.TPM != p.Boot.TPM ||
		sent.Image.RollbackProtection != p.Image.RollbackProtection ||
		sent.Network.SecureChannel != p.Network.SecureChannel || !slices.ContainsFunc(sent.Network.Listen, app.HostSSH) {
		t.Fatalf("launch modified Debian defaults: %+v", sent)
	}
}

func TestNewVMUsesFirstMatchingTemplate(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("SCURO_POLICY_PATH", dir)
	data, err := os.ReadFile("../../images/debian/policy.json")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "debian.json")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	m := newVMModel(t, "box")
	m.stor.Images[0] = debianImage
	m.nv.image = "debian"
	m.polFiles = scanPolicies(dir)
	fallback := m.polFiles[0]
	fallback.Path = "/etc/scuro/policies/debian.json"
	m.polFiles = append(m.polFiles, fallback)
	m.nvImageDefaults()
	if m.nv.tmpl == nil || m.nv.tmpl.Path != path {
		t.Fatalf("expected template %s, got %+v", path, m.nv.tmpl)
	}
	m.setNVTemplate(nil)
	m.polFiles[0].Pol = nil
	m.nvImageDefaults()
	if m.nv.tmpl != nil || !strings.Contains(m.nvBlocker(), path) {
		t.Fatalf("invalid override should block launch: template %+v, blocker %q", m.nv.tmpl, m.nvBlocker())
	}
	m.setNVTemplate(&fallback)
	if m.nv.policyProblem != "" {
		t.Fatal("explicit template choice did not clear the problem")
	}
}

func TestReuseVaultRowOnlyForAKeptVault(t *testing.T) {
	m := newVMModel(t, "abc")
	m.w, m.h = 100, 30
	if strings.Contains(m.render(), "Reuse Vault") {
		t.Fatal("reuse row shown with no vault kept for the name")
	}
	m.nv.sel = nvVault
	press(m, "j")
	if m.nv.sel != nvScratch {
		t.Fatalf("down from Vault went to row %d, want Scratch", m.nv.sel)
	}
	// A hostname made from the label skips a kept vault's hostname. One
	// already shown is kept, and the form asks for a new choice.
	m.stor.Vaults = []helperipc.VaultInfo{{Name: "abc", MiB: 1024}}
	if host := m.nvHost(); host != "abc" || !strings.Contains(m.nvBlocker(), "was taken since it was shown") {
		t.Fatalf("auto hostname %q next to a kept vault: %q", host, m.nvBlocker())
	}
	nvRow(m, nvHostname)
	typeText(m, "")
	if host := m.nvHost(); host != "abc-2" || strings.Contains(m.render(), "Reuse Vault") {
		t.Fatalf("auto hostname %q next to a kept vault", host)
	}
	// Typing that hostname in offers the vault, and asks for a choice.
	nvRow(m, nvHostname)
	m.text.buf = nil
	typeText(m, "abc")
	if !strings.Contains(m.render(), "Reuse Vault") {
		t.Fatal("reuse row missing for a kept vault")
	}
	nvRow(m, nvImage)
	pick(t, m, "base")
	m.nv.vaultMiB = 1024
	if why := m.nvBlocker(); !strings.Contains(why, "A vault of an earlier VM has the hostname abc") {
		t.Fatalf("blocker without a reuse choice: %q", why)
	}
	m.nv.sel = nvVault
	press(m, "j")
	if m.nv.sel != nvReuseVault {
		t.Fatalf("down from Vault went to row %d, want Reuse Vault", m.nv.sel)
	}
	press(m, "\r")
	if !m.nv.reuseVault {
		t.Fatal("Enter did not turn reuse on")
	}
	// The kept vault is attached by a start only.
	if a := press(m, "s"); a != nil || !strings.Contains(m.status, "Create and Start only") {
		t.Fatalf("save with a kept vault: %+v %q", a, m.status)
	}
	a := press(m, "y")
	if a == nil || a.Req.Op != opNewVMStart || !a.Req.ReuseVault || !strings.Contains(a.Req.Policy, `"abc"`) {
		t.Fatalf("start with a kept vault: %+v %q", a, m.status)
	}
	// Another hostname turns reuse off again.
	m = newVMModel(t, "abc")
	m.stor.Vaults = []helperipc.VaultInfo{{Name: "abc", MiB: 1024}}
	m.nv.host, m.nv.hostManual, m.nv.vaultMiB, m.nv.reuseVault = "abc", true, 1024, true
	nvRow(m, nvHostname)
	m.text.buf = nil
	typeText(m, "abd")
	if m.nv.reuseVault {
		t.Fatal("reuse stayed on for another hostname")
	}
}

// The Settings row must not read Valid while a save would refuse the missing key.
func TestNewVMSettingsRowNamesMissingKey(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	m := newVMModel(t, "debian-box")
	m.stor.Images[0] = debianImage
	nvRow(m, nvImage)
	pick(t, m, "debian")
	text, err := os.ReadFile("../../images/debian/policy.json")
	if err != nil {
		t.Fatal(err)
	}
	p, err := policy.Parse(text)
	if err != nil {
		t.Fatal(err)
	}
	m.result(dashResult{act: app.DashAction{Req: helperipc.Request{Op: opPolicyScan}, Local: true},
		pol: []app.PolFile{{File: "debian.json", Path: "/etc/scuro/policies/debian.json", Text: text, Pol: p}}})
	if v, note, _ := m.nvValue(nvSettings); v != "Not Ready" || !strings.Contains(note, "SSH key needed") {
		t.Fatalf("Settings row without a key: %q, %q", v, note)
	}
	if a := press(m, "y"); a != nil || !strings.Contains(m.status, "SSH key needed") {
		t.Fatalf("start without a key: %+v %q", a, m.status)
	}
	// A kept vault has the keys of its first start.
	m.nv.host, m.nv.hostManual = "restored", true
	m.stor.Vaults = []helperipc.VaultInfo{{Name: "restored", MiB: m.nv.vaultMiB}}
	m.nv.reuseVault = true
	if v, note, _ := m.nvValue(nvSettings); v != "Valid" {
		t.Fatalf("Settings row with a kept vault: %q, %q", v, note)
	}
	if v, note, _ := m.nvValue(nvLogin); v != "On" || note != nvVaultKeys {
		t.Fatalf("Host SSH with a kept vault: %q, %q", v, note)
	}
	// Access is closed, so the page repeats the warning above the actions.
	// Create and Start is the default, also if Create and Connect was before.
	m.nv.sel = nvActions
	if page := plainRender(m); !strings.Contains(page, nvVaultKeys) || strings.Index(page, "[ Create and Start ]") > strings.Index(page, "[ Create and Connect ]") {
		t.Fatalf("the page of a kept vault:\n%s", page)
	}
	if got := m.nvActs()[m.nvActIndex()]; got != nvActStart {
		t.Fatalf("the default action of a kept vault: %+v", got)
	}
	if hint := m.keyHint(80); !strings.Contains(hint, "y Start") {
		t.Fatalf("80-column footer of a kept vault: %q", hint)
	}
	m.key(dashKey{code: keyRight})
	if got := m.nvActs()[m.nvActIndex()]; got != nvActConnect {
		t.Fatalf("the next action of a kept vault: %+v", got)
	}
	m.key(dashKey{code: keyLeft})
	writeDebianKey(t, home)
	m.nv.keysAt = time.Time{}
	if got := m.nvActs()[m.nvActIndex()]; got != nvActConnect || strings.Contains(plainRender(m), nvVaultKeys) {
		t.Fatalf("the default action with a key: %+v", got)
	}
	if err := os.RemoveAll(filepath.Join(home, ".ssh")); err != nil {
		t.Fatal(err)
	}
	m.nv.keysAt = time.Time{}
	if a := m.key(dashKey{code: keyEnter}); a == nil || a.Connect || a.Req.Op != opNewVMStart || !a.Req.ReuseVault || len(a.Req.LoginKeys) != 0 || !strings.Contains(a.Done, nvVaultKeys) {
		t.Fatalf("start with a kept vault: %+v %q", a, m.status)
	}
	m.mode, m.busy, m.stor.Vaults, m.nv.reuseVault = modeLaunch, "", nil, false
	writeDebianKey(t, home)
	m.nv.keysAt = time.Time{}
	if v, _, _ := m.nvValue(nvSettings); v != "Valid" {
		t.Fatalf("Settings row with a key: %q", v)
	}
}

// An 80-column New VM footer still offers the capacity preview.
func TestNewVMFooterKeepsPreviewAt80Columns(t *testing.T) {
	m := newVMModel(t, "box")
	if hint := m.keyHint(80); !strings.Contains(hint, "p Capacity") || !strings.Contains(hint, "s Save") || !strings.Contains(hint, "y Start") {
		t.Fatalf("80-column footer: %q", hint)
	}
}

// The Project row makes the new VM join a project when it is saved.
func TestNewVMJoinsProject(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	path, err := app.CreateEmptyProject("lab")
	if err != nil {
		t.Fatal(err)
	}
	forgetProjectIndex()
	m := newVMModel(t, "agent1")
	nvRow(m, nvTemplate)
	pick(t, m, "web")
	nvRow(m, nvImage)
	pick(t, m, "base")
	nvRow(m, nvProject)
	pick(t, m, "lab")
	if v, _, _ := m.nvValue(nvProject); v != "lab" {
		t.Fatal(v)
	}
	a := press(m, "y")
	if a == nil || a.Req.Op != opNewVMStart || a.Req.Label != "agent1" || !a.Local || a.Project != path || !strings.HasSuffix(a.Done, " in lab") {
		t.Fatalf("start in a project: %+v %q", a, m.status)
	}
	// Save alone joins the project too.
	m = newVMModel(t, "agent2")
	nvRow(m, nvTemplate)
	pick(t, m, "web")
	nvRow(m, nvImage)
	pick(t, m, "base")
	nvRow(m, nvProject)
	pick(t, m, "lab")
	a = press(m, "s")
	if a == nil || a.Req.Op != opNewVM || a.Req.Label != "agent2" || a.Project != path || !strings.HasPrefix(a.Done, "Saved agent2, stopped") {
		t.Fatalf("save in a project: %+v %q", a, m.status)
	}
}

// A source rule on another port and a port 22 rule open only to another VM
// do not meet an image's needs. The form keeps the template as scuro create
// does, and adds the HTTPS rule and the host only when asked to.
func TestImageNeedsPortAndHostLogin(t *testing.T) {
	writeDebianKey(t, t.TempDir())
	m := newVMModel(t, "box")
	src := `{"version":1,"name":"web","image":{"min_tier":"native"},"gpu":{"mode":"none"},
	  "resources":{"vcpus":1,"memory_mib":512,"vault_mib":4096,"scratch_mib":128},
	  "network":{"egress":[{"host":"deb.debian.org","ports":[80],"access":"read_only"}],
	    "listen":[{"port":22,"from":["peer"]}]}}`
	pol, err := policy.Parse([]byte(src))
	if err != nil {
		t.Fatal(err)
	}
	m.polFiles[0].Text, m.polFiles[0].Pol = []byte(src), pol
	nvRow(m, nvTemplate)
	pick(t, m, "web")
	nvRow(m, nvImage)
	pick(t, m, "debian")
	p, _, err := m.compose()
	if err != nil {
		t.Fatal(err)
	}
	// The same template and image make the same policy as scuro create.
	text, err := policy.ForNewVM([]byte(src), "box", "debian")
	if err != nil {
		t.Fatal(err)
	}
	created, err := policy.Parse(text)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(p, created) {
		t.Errorf("the form changed the template:\nform   %+v\ncreate %+v", p, created)
	}
	nvRow(m, nvSources)
	nvRow(m, nvLogin)
	if p, _, err = m.compose(); err != nil {
		t.Fatal(err)
	}
	if !app.CoversSource(p, "deb.debian.org") {
		t.Errorf("no HTTPS rule for the install source: %+v", p.Network.Egress)
	}
	if len(p.Network.Listen) != 1 || !app.HostSSH(p.Network.Listen[0]) || !slices.Contains(p.Network.Listen[0].From, "peer") {
		t.Errorf("login rule: %+v", p.Network.Listen)
	}
}

// A template names the image its VMs boot. Start From takes it while the
// form has no image, or only an earlier template's. An image chosen on the
// form stays, the Image row says it replaces the template's, and the saved
// and exported policy names the image the VM boots.
func TestNewVMTemplateImage(t *testing.T) {
	m := newVMModel(t, "box")
	dir := t.TempDir()
	for name, image := range map[string]string{"pinned-web": "web", "pinned-gone": "gone", "base": ""} {
		img := `"min_tier":"native"`
		if image != "" {
			img += `,"name":"` + image + `"`
		}
		text := `{"version":1,"name":"` + name + `","image":{` + img + `},"gpu":{"mode":"none"},"resources":{"vcpus":1,"memory_mib":512}}`
		if err := os.WriteFile(filepath.Join(dir, name+".json"), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	m.polFiles = scanPolicies(dir)

	nvRow(m, nvTemplate)
	pick(t, m, "pinned-web")
	if m.nv.image != "web" || !m.nv.imageFromTemplate {
		t.Fatalf("Start From did not take the template's image: %q", m.nv.image)
	}
	nvRow(m, nvTemplate)
	pick(t, m, "base")
	if m.nv.image != "base" {
		t.Fatalf("an earlier template's image stayed: %q", m.nv.image)
	}
	nvRow(m, nvTemplate)
	pick(t, m, "pinned-gone")
	if m.nv.image != "" || m.nv.sel != nvImage || !strings.Contains(m.status, "The template names the image gone, which is not installed") {
		t.Fatalf("a missing image: %q, row %d, %q", m.nv.image, m.nv.sel, m.status)
	}

	nvRow(m, nvTemplate)
	pick(t, m, "pinned-web")
	nvRow(m, nvImage)
	pick(t, m, "base")
	nvRow(m, nvTemplate)
	pick(t, m, "pinned-web")
	if m.nv.image != "base" {
		t.Fatalf("Start From replaced the image chosen on the form: %q", m.nv.image)
	}
	if v, note, _ := m.nvValue(nvImage); v != "base" || !strings.Contains(note, "Replaces the template's web") {
		t.Errorf("Image row: %q %q", v, note)
	}
	nvRow(m, nvExport)
	a := press(m, "y")
	if a == nil || len(a.Argv) != 3 || a.Req.Image != "base" {
		t.Fatalf("save: %+v %q", a, m.status)
	}
	for what, text := range map[string]string{"saved": a.Req.Policy, "exported": a.Argv[1]} {
		p, err := policy.Parse([]byte(text))
		if err != nil || p.Image.Name != "base" {
			t.Errorf("the %s policy does not name the image the VM boots: %v\n%s", what, err, text)
		}
	}
}
