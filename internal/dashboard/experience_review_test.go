package dashboard

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"scuro/internal/app"
	"scuro/internal/fit"
	"scuro/internal/helperipc"
	"scuro/internal/policy"
)

func TestExperienceReviewReach(t *testing.T) {
	m := detailModel()
	m.infoSec = detReach
	m.h = 90
	m.info.Live = true
	m.info.Egress = nil
	m.info.Routes = []string{"db:5432"}
	m.info.SavedPolicyHash = ""
	m.info.SavedChanges = nil
	out := plainRender(m)
	if !strings.Contains(out, "ACCESS") {
		t.Fatal("missing Access table")
	}
	for _, bad := range []string{"Every outbound connection is refused", "The saved policy matches the running one"} {
		if strings.Contains(out, bad) {
			t.Errorf("unsupported claim with a VM route and no saved hash: %s", bad)
		}
	}
}

func TestExperienceReviewCapacity(t *testing.T) {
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
	m.result(result)
	press(m, "\x1b")
	if v, _, _ := m.nvValue(nvCapacity); v != "Insufficient" {
		t.Fatalf("expected Insufficient, got %q", v)
	}
	if a := press(m, "y"); a != nil && a.Req.Op == opNewVMStart {
		t.Error("Create and Start submitted with a known memory shortage")
	}
}

func reviewDebianTemplate(t *testing.T, hostExec bool) *dashModel {
	t.Helper()
	m := personalDebian(t, func(s string) string {
		if hostExec {
			return strings.Replace(s, `"network": {`, `"network": {"host_exec":true,`, 1)
		}
		return s
	})
	if m.nv.tmpl.Pol.Network.HostExec != hostExec {
		t.Fatal("host commands not as asked")
	}
	return m
}

// personalDebian opens New VM for the Debian image with a personal
// debian.json, the installed one changed by edit, in place of the installed
// policy.
func personalDebian(t *testing.T, edit func(string) string) *dashModel {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("SCURO_POLICY_PATH", dir)
	data, err := os.ReadFile("../../images/debian/policy.json")
	if err != nil {
		t.Fatal(err)
	}
	installed := bytes.Clone(data)
	data = []byte(edit(string(data)))
	if err = os.WriteFile(filepath.Join(dir, "debian.json"), data, 0600); err != nil {
		t.Fatal(err)
	}
	writeDebianKey(t, t.TempDir())
	m := newVMModel(t, "box")
	m.polFiles = scanPolicies(dir)
	if len(m.polFiles) != 1 || m.polFiles[0].Pol == nil {
		t.Fatal("invalid personal policy fixture")
	}
	fallback := m.polFiles[0]
	fallback.Text = installed
	fallback.Pol, err = policy.Parse(installed)
	if err != nil {
		t.Fatal(err)
	}
	fallback.Path = filepath.Join(app.SystemPolicyDir, "debian.json")
	m.polFiles = append(m.polFiles, fallback)
	m.nvImageDefaults()
	if !m.nv.autoPolicy || m.nv.tmpl == nil {
		t.Fatalf("missing automatic template: %s", m.nvBlocker())
	}
	return m
}

func TestExperienceReviewChangeImage(t *testing.T) {
	m := reviewDebianTemplate(t, false)
	nvRow(m, nvCPU)
	pick(t, m, "4")
	nvRow(m, nvInternet)
	pick(t, m, "None")
	nvRow(m, nvImage)
	pick(t, m, "base")
	if m.nv.vcpus != 4 {
		t.Errorf("image change lost explicit CPU count, now %d", m.nv.vcpus)
	}
	nvRow(m, nvImage)
	pick(t, m, "debian")
	p, _, err := m.compose()
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Network.Egress) > 0 {
		t.Errorf("switching back to Debian silently reversed Internet None: %+v", p.Network.Egress)
	}
}

func TestExperienceReviewPersonalPolicy(t *testing.T) {
	m := reviewDebianTemplate(t, true)
	if why := m.nvBlocker(); why != "" {
		t.Fatalf("invalid fixture: %s", why)
	}
	if a := press(m, "c"); a != nil && a.Req.Op == opNewVMStart {
		t.Error("submitted broader personal policy with host commands before explicit review")
	}
}

func TestExperienceReviewPersistentDisk(t *testing.T) {
	m := newVMModel(t, "box")
	im := helperipc.ImageInfo{Name: "imported", Boot: "disk", Tier: "native"}
	m.stor.Images = append(m.stor.Images, im)
	m.nvChooseImage(im)
	m.setNVTemplate(nil)
	p, _, err := m.compose()
	if err != nil {
		t.Fatal(err)
	}
	if p.Boot.Disk != "" || p.Resources.VaultMiB != 0 {
		t.Fatal("expected default imported disk without a vault")
	}
	if strings.Contains(strings.Join(m.nvNotes(), " "), "No files stay") {
		t.Error("persistent imported disk described as disposable")
	}
}

// A second New VM opens with a populated cache. Remove host_exec on disk
// before opening it, then supply the fresh scan through the normal result path.
func TestExperienceReviewPolicyRefresh(t *testing.T) {
	m := reviewDebianTemplate(t, true)
	path := m.nv.tmpl.Path
	m.setPolicies(m.polFiles, nil)
	data, err := os.ReadFile("../../images/debian/policy.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	m.mode = modeList
	a := press(m, "n")
	if a == nil || a.Req.Op != opStorage {
		t.Fatal("expected storage refresh")
	}
	scan := m.result(dashResult{act: *a, resp: &helperipc.Response{}, stor: m.stor})
	if scan == nil || scan.Req.Op != opPolicyScan {
		t.Fatal("expected policy refresh")
	}
	files := scanPolicies(filepath.Dir(path))
	if len(files) != 1 || files[0].Pol == nil || files[0].Pol.Network.HostExec {
		t.Fatal("expected a fresh policy without host_exec")
	}
	m.result(dashResult{act: *scan, pol: files})
	p, _, err := m.compose()
	if err != nil {
		t.Fatal(err)
	}
	if p.Network.HostExec && m.nvBlocker() == "" {
		t.Error("new form still permits host commands after a successful refresh removed the grant")
	}
}

func TestExperienceReviewStoppedWithoutClient(t *testing.T) {
	withoutSSHClient(t)
	m := connectModel()
	m.selectVM("idle")
	if a := press(m, "o"); a != nil && a.Req.Op == helperipc.OpStartSaved {
		t.Error("submitted start for SSH when the host has no SSH client")
	}
}

func TestExperienceReviewServicePort(t *testing.T) {
	m := reviewDebianTemplate(t, false)
	file := *m.nv.tmpl
	file.Text = bytes.Replace(file.Text, []byte(`"port": 22`), []byte(`"port": 8080`), 1)
	p, err := policy.Parse(file.Text)
	if err != nil {
		t.Fatal(err)
	}
	file.Pol = p
	m.setNVTemplate(&file)
	effective, _, err := m.compose()
	if err != nil {
		t.Fatal(err)
	}
	ports := hostPortsOf(effective)
	if len(ports) != 1 || ports[0] != 8080 {
		t.Fatalf("expected only port 8080, got %v", ports)
	}
	if m.nvActs()[0].connect {
		t.Error("Debian with only port 8080 from host defaults to SSH")
	}
}

func TestExperienceReviewRetryTarget(t *testing.T) {
	m := connectModel()
	m.listSec = listStopped
	other := helperipc.VMInfo{Name: "other", State: helperipc.StateStopped, Definition: "d3", HostPorts: []int{22}}
	m.setVMs([]helperipc.VMInfo{{Name: "idle", State: helperipc.StateStopped, Definition: "d2", HostPorts: []int{22}}, other})
	if !m.selectVM("idle") {
		t.Fatal("missing idle")
	}
	start := press(m, "o")
	if start == nil || start.Req.Op != helperipc.OpStartSaved {
		t.Fatal("expected start")
	}
	live := helperipc.VMInfo{Name: "idle", State: helperipc.StateRunning, PID: 123, Instance: "i5", HostPorts: []int{22}}
	login := m.result(dashResult{act: *start, resp: &helperipc.Response{VMs: []helperipc.VMInfo{live}}})
	if login == nil || login.Req.Op != opConnect {
		t.Fatal("expected login")
	}
	list := m.result(dashResult{act: *login, resp: &helperipc.Response{Log: "255"}})
	if list == nil || list.Req.Op != helperipc.OpList {
		t.Fatal("expected refresh")
	}
	m.result(dashResult{act: *list, resp: &helperipc.Response{VMs: []helperipc.VMInfo{live, other}}})
	if !strings.Contains(m.status, "Press o to try again") {
		return
	}
	before := m.status
	a := press(m, "o")
	if a != nil && (a.Req.Op != opConnect || a.Req.Name != "idle" || len(a.Argv) != 1 || a.Argv[0] != "i5") {
		t.Fatalf("after %q, o issued %s for %q", before, a.Req.Op, a.Req.Name)
	}
}

// A broader personal copy asks first; choosing it is bound to its text,
// and the installed policy is the other way on.
func TestExperienceFixPersonalPolicyChoice(t *testing.T) {
	m := reviewDebianTemplate(t, true)
	if a := press(m, "c"); a != nil || m.mode != modeMenu {
		t.Fatalf("expected the policy question, got %+v mode %v", a, m.mode)
	}
	if m.menu.sel != 0 || m.menu.items[0].label != "Cancel" {
		t.Fatalf("Cancel must be first and chosen: %+v", m.menu.items)
	}
	if !strings.Contains(strings.Join(m.menu.info, " "), "run commands and copy files") {
		t.Fatalf("the question does not name the addition: %q", m.menu.info)
	}
	plainRender(m) // every listed change is shown before a choice counts
	a := pick(t, m, "Use Personal Policy")
	if a == nil || a.Req.Op != opNewVMStart || !a.Connect {
		t.Fatalf("Use Personal Policy did not continue: %+v", a)
	}
	sent, err := policy.Parse([]byte(a.Req.Policy))
	if err != nil || !sent.Network.HostExec {
		t.Fatalf("sent %+v %v", sent, err)
	}

	m = reviewDebianTemplate(t, true)
	press(m, "y")
	plainRender(m)
	pick(t, m, "Use Installed Policy")
	if m.mode != modeLaunch || m.nv.tmpl == nil || m.nv.tmpl.Pol.Network.HostExec {
		t.Fatalf("installed policy not chosen: mode %v", m.mode)
	}

	// The installed default alone asks nothing.
	m = reviewDebianTemplate(t, false)
	if o := m.nvOverrideReview(); o != nil {
		t.Fatalf("an equal copy asks: %+v", o)
	}
}

// Capacity: a check for another configuration neither blocks nor allows.
func TestExperienceFixStaleShortage(t *testing.T) {
	m := newVMModel(t, "box")
	nvRow(m, nvImage)
	pick(t, m, "base")
	nvRow(m, nvTemplate)
	pick(t, m, "Blank Policy")
	a := press(m, "p")
	m.result(dashResult{act: *a, resp: &helperipc.Response{StartPlan: &helperipc.StartPlan{
		Name: "box", Image: "base", Capacity: fit.Assessment{Problems: []string{"Insufficient host memory"}},
	}}})
	press(m, "\x1b")
	if a := press(m, "y"); a != nil || !strings.Contains(m.status, "Insufficient host memory") {
		t.Fatalf("shortage not shown: %+v %q", a, m.status)
	}
	if a := press(m, "s"); a == nil || a.Req.Op != opNewVM {
		t.Fatalf("Save Stopped must stay available: %+v %q", a, m.status)
	}
}
