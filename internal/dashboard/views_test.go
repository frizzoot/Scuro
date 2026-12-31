package dashboard

import (
	"errors"
	"strings"
	"testing"

	"scuro/internal/app"
	"scuro/internal/buildinfo"
	"scuro/internal/helperipc"
)

func TestAttentionView(t *testing.T) {
	m := testModel()
	press(m, "1")
	press(m, "]") // Projects
	if a := press(m, "]"); a == nil || a.Req.Op != opReport || m.mode != modeView || !strings.HasSuffix(m.position(), "Attention") {
		t.Fatalf("] from Inventory: %+v mode %v %q", a, m.mode, m.position())
	}
	rep, err := app.ReadReport(reportTestDeps())
	if err != nil {
		t.Fatal(err)
	}
	m.result(dashResult{act: *reportAction(), resp: &helperipc.Response{}, rep: rep})
	got := plainScreen(m)
	for _, want := range []string{"LEVEL", "Image", "old", "Signature does not verify", "Policy", "bad.json", "Machine"} {
		if !strings.Contains(got, want) {
			t.Errorf("attention lacks %q:\n%s", want, got)
		}
	}
	items := m.attention()
	if items[0].Level != "Error" || items[len(items)-1].Level == "Error" && len(items) > 1 && items[0].Level != "Error" {
		t.Fatalf("errors are not first: %+v", items)
	}
	// Enter opens the list that holds the item.
	for i, it := range items {
		m.gotoSection(screenHome, sectionIndex(screenHome, "Attention"))
		m.viewSel[viewAttention] = i
		press(m, "\r")
		if g, s := m.place(); g != it.Screen || screenSections[g][s].name != it.Section {
			t.Errorf("%s %s opened %s › %s", it.Kind, it.Name, screenNames[g], screenSections[g][s].name)
		}
	}
	// Host component build mismatches open Host › Overview without a row-lookup error on refresh.
	m.rep = &app.ReportData{Builds: []buildinfo.Component{{Component: "daemon_router", Status: "different"}}}
	m.gotoSection(screenHome, sectionIndex(screenHome, "Attention"))
	if !strings.Contains(plainScreen(m), "Daemon Router") {
		t.Errorf("host build finding not humanized:\n%s", plainScreen(m))
	}
	a := press(m, "\r")
	if m.mode != modeHost || a == nil {
		t.Fatalf("Enter on a host build: mode=%v act=%+v, want modeHost", m.mode, a)
	}
	m.result(dashResult{act: *a, resp: &helperipc.Response{}, host: hostModel().host})
	if strings.Contains(m.status, "Could not find") {
		t.Errorf("host build jump reported missing row after refresh: %q", m.status)
	}
	// Guest agent build mismatches open Machines › All with that VM selected,
	// and clear on Recheck once the reported agent matches the host agent.
	cleanBuild := &buildinfo.Identity{
		Version: "v0.4.0", Revision: strings.Repeat("a", 40),
		SourceState: "clean", GoVersion: "go1.25.0", GOOS: "linux", GOARCH: "amd64",
	}
	otherBuild := &buildinfo.Identity{
		Version: "v0.4.0", Revision: strings.Repeat("b", 40),
		SourceState: "clean", GoVersion: "go1.25.0", GOOS: "linux", GOARCH: "amd64",
	}
	m.setVMs([]helperipc.VMInfo{
		{Name: "alpha", State: helperipc.StateRunning},
		{Name: "debian", State: helperipc.StateRunning},
	})
	m.rep = &app.ReportData{Builds: []buildinfo.Component{
		{Component: "host_agent", Installed: cleanBuild, Status: "installed_only"},
		{Component: "guest_agent", VM: "debian", Running: otherBuild, Status: "reported", SourceDiffers: true},
	}}
	m.gotoSection(screenHome, sectionIndex(screenHome, "Attention"))
	if out := plainScreen(m); !strings.Contains(out, "Guest Agent (debian)") || !strings.Contains(out, "different release or checkout") {
		t.Errorf("guest agent finding wording:\n%s", out)
	}
	a = press(m, "\r")
	if a != nil {
		m.result(dashResult{act: *a, resp: &helperipc.Response{VMs: m.allVMs}})
	}
	if v, ok := m.selected(); m.mode != modeList || !ok || v.Name != "debian" {
		t.Errorf("Enter on guest_agent (debian): mode=%v sel=%+v, want Machines › debian", m.mode, v)
	}
	// Recheck with confirmed matching guest and host agent clears the finding.
	m.rep = &app.ReportData{Builds: []buildinfo.Component{
		{Component: "host_agent", Installed: cleanBuild, Status: "installed_only"},
		{Component: "guest_agent", VM: "debian", Running: cleanBuild, Status: "reported", SourceDiffers: false},
	}}
	m.gotoSection(screenHome, sectionIndex(screenHome, "Attention"))
	if len(m.attention()) != 0 {
		t.Errorf("matching guest agent did not clear Attention finding: %+v", m.attention())
	}
	// Controls screen uses idiomatic Linux "Root" terminology rather than "Administrator".
	m.mode = modeSettings
	m.setSec = 1
	m.admin = false
	if out := plainScreen(m); !strings.Contains(out, "Root Only") || strings.Contains(strings.ToLower(out), "administrator") {
		t.Errorf("Controls screen wording:\n%s", out)
	}
	m.controlSel = 0
	press(m, "\r")
	if !strings.Contains(m.status, "requires root") {
		t.Errorf("non-root scope status = %q, want 'requires root'", m.status)
	}
	m.rep = &app.ReportData{}
	m.gotoSection(screenHome, sectionIndex(screenHome, "Attention"))
	if !strings.Contains(plainScreen(m), "Nothing needs attention") {
		t.Error("an empty list does not say so")
	}
}

func TestNetActivityOfOldService(t *testing.T) {
	m := testModel()
	press(m, "3")
	var a *app.DashAction
	for i := 0; i < 6 && !strings.HasSuffix(m.position(), "Network Activity"); i++ {
		a = press(m, "]")
	}
	if a == nil || a.Req.Op != opDetails || !a.Local || m.mode != modeView {
		t.Fatalf("Network Activity did not read the details: %+v", a)
	}
	det := map[string]*helperipc.VMDetail{"web": {Denied: []helperipc.DeniedInfo{
		{At: 990, Dest: "example.com:443", Reason: "Not allowed by the policy"},
		{At: 980, Dest: "example.com:443", Reason: "Not allowed by the policy"},
		{At: 995, Dest: "db:5432", Reason: "Route not allowed"},
	}}}
	m.result(dashResult{act: *a, resp: &helperipc.Response{}, det: vmDetails{info: det, old: true}})
	rs := m.netRows()
	if len(rs) != 2 || rs[0].dest != "db:5432" || rs[1].count != 2 || rs[1].at != 990 {
		t.Fatalf("rows not grouped newest first: %+v", rs)
	}
	if got := plainScreen(m); !strings.Contains(got, "agreement of the other VM") {
		t.Errorf("the selected row is not explained:\n%s", got)
	}
	press(m, "\x1b[B")
	got := plainScreen(m)
	for _, want := range []string{"DESTINATION", "example.com:443", "no internet access", "older than this dashboard", "Blocked"} {
		if !strings.Contains(got, want) {
			t.Errorf("the list lacks %q:\n%s", want, got)
		}
	}
	if m.sectionCount() != "2 Blocked" {
		t.Errorf("count %q", m.sectionCount())
	}
}

func TestTrustAndDoctorViews(t *testing.T) {
	m := testModel()
	m.loaded = true
	press(m, "5")
	for i := 0; i < 5 && !strings.HasSuffix(m.position(), "VM Protections"); i++ {
		press(m, "]")
	}
	if m.mode != modeView || m.viewSec != viewTrust {
		t.Fatalf("no VM Protections section: %v %q", m.mode, m.position())
	}
	got := plainScreen(m)
	for _, want := range []string{"CHANNEL", "web", "Secure", "Plaintext", "Not Checked"} {
		if !strings.Contains(got, want) {
			t.Errorf("trust lacks %q:\n%s", want, got)
		}
	}
	press(m, "6")
	var a *app.DashAction
	for i := 0; i < 5 && !strings.HasSuffix(m.position(), "Doctor"); i++ {
		a = press(m, "]")
	}
	if a == nil || a.Req.Op != opDoctor || m.viewSec != viewDoctor {
		t.Fatalf("Doctor did not run the checks: %+v", a)
	}
	m.result(dashResult{act: *a, resp: &helperipc.Response{}, doc: []app.DoctorFinding{{Level: "OK", Message: "KVM is available."}, {Level: "Warning", Message: "No IOMMU."}}})
	got = plainScreen(m)
	for _, want := range []string{"CHECK", "KVM is available.", "Warning"} {
		if !strings.Contains(got, want) {
			t.Errorf("doctor lacks %q:\n%s", want, got)
		}
	}
	m.readOnly = true
	if !readOnlyOps[opDoctor] || !readOnlyOps[opDetails] {
		t.Fatal("views must work read-only")
	}
}

func TestAttentionSelectsImageOnRefresh(t *testing.T) {
	m := testModel()
	m.gotoSection(screenHome, sectionIndex(screenHome, "Attention"))
	im := helperipc.ImageInfo{Name: "bad", Error: "signature does not verify"}
	m.rep = &app.ReportData{Images: []helperipc.ImageInfo{im}}
	a := press(m, "\r")
	if a == nil || a.Req.Op != opStorage {
		t.Fatalf("attention returned %+v", a)
	}
	m.result(dashResult{act: *a, stor: &app.StorageData{Images: []helperipc.ImageInfo{{Name: "base"}, im}}})
	if m.stSel[stImages] != 1 {
		t.Fatalf("attention did not select the affected image: %d", m.stSel[stImages])
	}
}

func TestNetActivityShowsUnavailableReads(t *testing.T) {
	m := testModel()
	a := m.gotoSection(screenNetwork, sectionIndex(screenNetwork, "net-activity"))
	det, err := readDetails(func(req helperipc.Request) (*helperipc.Response, error) {
		if req.Op == helperipc.OpList {
			return &helperipc.Response{VMs: []helperipc.VMInfo{{Name: "web", State: helperipc.StateRunning}}}, nil
		}
		return nil, errors.New("VM detail unavailable")
	}, false)
	if err != nil {
		t.Fatal(err)
	}
	m.result(dashResult{act: *a, det: det})
	if got := plainScreen(m); !strings.Contains(got, "Cannot read 1 VM") || strings.Contains(got, "No network activity") {
		t.Fatalf("the screen implies complete data:\n%s", got)
	}
	if retry := press(m, "r"); retry == nil || retry.Req.Op != opDetails {
		t.Fatalf("could not retry: %+v", retry)
	}
}

// Forwards need no VM, and an empty list offers only what works.
func TestEmptyMachinesList(t *testing.T) {
	m := testModel()
	m.setVMs(nil)
	if h := m.keyHint(100); strings.Contains(h, "Details") || strings.Contains(h, "Start") || !strings.Contains(h, "n New") {
		t.Errorf("key line for an empty list: %q", h)
	}
	press(m, "f")
	if m.mode != modeNet || m.statusE {
		t.Errorf("f with no VM: mode %v, status %q", m.mode, m.status)
	}
}

func TestDoctorSummaryAndProblemsFilter(t *testing.T) {
	m := testModel()
	m.w, m.h = 120, 24
	m.mode = modeView
	m.viewSec = viewDoctor
	m.doctor = []app.DoctorFinding{
		{Group: "Required", Level: "OK", Message: "/dev/kvm available"},
		{Group: "Required", Level: "OK", Message: "systemd available"},
		{Group: "Image Builds", Level: "Warning", Message: "mkosi not installed", Hint: "Install mkosi to build custom images"},
		{Group: "Optional", Level: "Error", Message: "IOMMU groups unavailable", Hint: "Enable VT-d for GPU passthrough"},
	}
	all := plainScreen(m)
	for _, want := range []string{"2 passed · 1 warning · 1 error", "Required", "Image Builds", "Optional", "/dev/kvm available", "mkosi not installed", "f Problems"} {
		if !strings.Contains(all, want) {
			t.Errorf("Doctor all view missing %q:\n%s", want, all)
		}
	}

	// Toggle problems-only with f: hides OK checks, shows hidden count, preserves groups.
	press(m, "f")
	if !m.doctorProblems {
		t.Fatal("f did not enable doctorProblems")
	}
	filtered := plainScreen(m)
	for _, want := range []string{"2 passed · 1 warning · 1 error · Problems only (2 passed hidden)", "Image Builds", "Optional", "mkosi not installed", "IOMMU groups unavailable", "f All"} {
		if !strings.Contains(filtered, want) {
			t.Errorf("Doctor problems view missing %q:\n%s", want, filtered)
		}
	}
	if strings.Contains(filtered, "/dev/kvm available") {
		t.Errorf("Doctor problems view should hide OK rows:\n%s", filtered)
	}

	// When all checks pass and filter is on, show empty-problems message with hidden count.
	m.doctor = []app.DoctorFinding{
		{Group: "Required", Level: "OK", Message: "/dev/kvm available"},
	}
	empty := plainScreen(m)
	if !strings.Contains(empty, "No warnings or errors (1 passed hidden") {
		t.Errorf("Doctor all-OK filtered view missing empty message:\n%s", empty)
	}

	// Pressing f again returns to all checks.
	press(m, "f")
	if m.doctorProblems {
		t.Fatal("second f did not disable doctorProblems")
	}
	if back := plainScreen(m); !strings.Contains(back, "/dev/kvm available") {
		t.Errorf("Doctor restored view missing OK row:\n%s", back)
	}
}
