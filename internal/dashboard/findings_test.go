package dashboard

import (
	"strings"
	"testing"
	"time"

	"scuro/internal/app"
	"scuro/internal/buildinfo"
	"scuro/internal/helperipc"
)

// Attention is clean for a project only on evidence: a check read and
// passed, and every member listed. Without a check it says so; an empty
// project is neutral.
func TestProjectAttentionNeedsEvidence(t *testing.T) {
	m := homeModel(t)
	m.setScope(homeScope{"/p/app/scuro.json", "app"})
	m.gotoSection(screenHome, sectionIndex(screenHome, "Attention"))
	if out := plainScreen(m); !strings.Contains(out, "Project check unavailable") || !strings.Contains(out, "Unchecked") {
		t.Fatalf("never checked:\n%s", out)
	}
	m.result(dashResult{act: app.DashAction{Req: helperipc.Request{Op: opProjects, Name: "/p/app/scuro.json"}, Local: true},
		resp: &helperipc.Response{}, projects: []app.ProjectResult{{Name: "app", Path: "/p/app/scuro.json", Status: "Pass", Members: m.homeIndex[0].Members}}})
	if out := plainScreen(m); strings.Contains(out, "Project check") || !strings.Contains(out, "Kernel") {
		t.Fatalf("passed, with the host's own findings:\n%s", out)
	}
	m.rep = &app.ReportData{At: time.Now(), VMs: []helperipc.VMInfo{{Name: "web", State: helperipc.StateStopped}, {Name: "db", State: helperipc.StateStopped}}}
	if out := plainScreen(m); !strings.Contains(out, "Nothing in this project needs attention. Project check passed") {
		t.Fatalf("passed:\n%s", out)
	}
	m.homeIndex = append(m.homeIndex, app.ProjectResult{Name: "new", Path: "/p/new/scuro.json"})
	m.setScope(homeScope{"/p/new/scuro.json", "new"})
	m.checks["/p/new/scuro.json"] = projectCheck{app.ProjectResult{Name: "new", Path: "/p/new/scuro.json", Status: "Pass"}, time.Now()}
	if out := plainScreen(m); !strings.Contains(out, "This project has no members yet") {
		t.Fatalf("empty:\n%s", out)
	}
}

func TestEmptyProjectAttention(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	path, err := app.CreateEmptyProject("new")
	if err != nil {
		t.Fatal(err)
	}
	p := app.ReadProject(path, nil)
	m := homeModel(t)
	m.homeIndex = []app.ProjectResult{p}
	m.setScope(homeScope{p.Path, p.Name})
	m.setProjects(dashResult{act: *m.scopeCheck(), projects: []app.ProjectResult{p}})
	m.rep = &app.ReportData{At: time.Now()}
	m.gotoSection(screenHome, sectionIndex(screenHome, "Attention"))
	t.Log(p.Status, plainScreen(m))
	if strings.Contains(plainScreen(m), "Last check failed") {
		t.Error("an empty project generated a false alarm")
	}
}

func TestAttentionInconclusiveChecks(t *testing.T) {
	m := testModel()
	report := func(health, status string) {
		m.result(dashResult{act: *reportAction(), resp: &helperipc.Response{}, rep: &app.ReportData{At: time.Now(), VMs: []helperipc.VMInfo{{Name: "web", State: helperipc.StateRunning, Health: health}}, Builds: []buildinfo.Component{{Component: "helper", Status: status}}}})
	}
	report("unhealthy", "different")
	report(helperipc.HealthStarting, buildinfo.Unknown)
	for _, r := range m.msgs {
		if r.result == resCleared {
			t.Errorf("unverified pass for %q (%s)", r.target, r.was)
		}
	}
}

func TestAttentionProjectEvidence(t *testing.T) {
	m := homeModel(t)
	m.setScope(homeScope{"/p/app/scuro.json", "app"})
	m.projects = []app.ProjectResult{{Path: m.scope.path, Name: "app", Status: "Fail", Members: m.homeIndex[0].Members}}
	m.rep = &app.ReportData{VMs: []helperipc.VMInfo{{Name: "web", State: helperipc.StateStopped}}}
	m.gotoSection(screenHome, sectionIndex(screenHome, "Attention"))
	if strings.Contains(plainScreen(m), "Nothing in this project needs attention") {
		t.Error("clean bill of health despite failed project check and unlisted member")
	}
}

func testBuildID(revChar, state string) *buildinfo.Identity {
	return &buildinfo.Identity{
		Version:     "v0.4.0",
		Revision:    strings.Repeat(revChar, 40),
		SourceState: state,
		GoVersion:   "go1.25.0",
		GOOS:        "linux",
		GOARCH:      "amd64",
	}
}

func TestGuestBuildFindingRequiresConfirmedMatch(t *testing.T) {
	m := testModel()
	hostClean := testBuildID("a", "clean")
	guestOld := testBuildID("b", "clean")
	guestDirty := testBuildID("a", "modified")
	send := func(builds []buildinfo.Component) {
		m.result(dashResult{act: *reportAction(), resp: &helperipc.Response{}, rep: &app.ReportData{At: time.Now(), Builds: builds}})
	}
	clearedCount := func() int {
		return len(keep(m.msgs, func(r message) bool { return r.result == resCleared }))
	}

	// 1. Initial confirmed mismatch.
	send([]buildinfo.Component{
		{Component: "host_agent", Installed: hostClean, Status: "installed_only"},
		{Component: "guest_agent", VM: "debian", Running: guestOld, Status: "reported", SourceDiffers: true},
	})
	if len(m.findings()) != 1 {
		t.Fatalf("expected 1 finding, got %+v", m.findings())
	}

	// 2. Host agent unavailable: must stay pending, never clear.
	send([]buildinfo.Component{
		{Component: "host_agent", Installed: nil, Status: buildinfo.Unknown},
		{Component: "guest_agent", VM: "debian", Running: hostClean, Status: "reported", SourceDiffers: false},
	})
	if fs := m.findings(); len(fs) != 1 || fs[0].unchecked != "Comparison unavailable" {
		t.Fatalf("unavailable host agent should keep finding pending: %+v", fs)
	}
	if clearedCount() != 0 {
		t.Fatalf("unavailable host agent falsely cleared finding: %+v", m.msgs)
	}

	// 3. Guest reports modified source tree: SameSource is unknown, so must stay pending.
	send([]buildinfo.Component{
		{Component: "host_agent", Installed: hostClean, Status: "installed_only"},
		{Component: "guest_agent", VM: "debian", Running: guestDirty, Status: "reported", SourceDiffers: false},
	})
	if fs := m.findings(); len(fs) != 1 || fs[0].unchecked != "Comparison unavailable" {
		t.Fatalf("modified guest tree should keep finding pending: %+v", fs)
	}
	if clearedCount() != 0 {
		t.Fatalf("modified guest tree falsely cleared finding: %+v", m.msgs)
	}

	// 4. Confirmed clean match between host agent and guest agent clears the finding.
	send([]buildinfo.Component{
		{Component: "host_agent", Installed: hostClean, Status: "installed_only"},
		{Component: "guest_agent", VM: "debian", Running: hostClean, Status: "reported", SourceDiffers: false},
	})
	if fs := m.findings(); len(fs) != 0 {
		t.Fatalf("confirmed matching guest agent did not clear finding: %+v", fs)
	}
	if clearedCount() != 1 {
		t.Fatalf("expected 1 cleared Activity record, got %d: %+v", clearedCount(), m.msgs)
	}
}

func TestBuildFindingIdentityNoCollision(t *testing.T) {
	m := testModel()
	hostClean := testBuildID("a", "clean")
	guestOld := testBuildID("b", "clean")
	send := func(builds []buildinfo.Component) {
		m.result(dashResult{act: *reportAction(), resp: &helperipc.Response{}, rep: &app.ReportData{At: time.Now(), Builds: builds}})
	}

	// A VM named "helper" must not collide with the host Root Helper component ("helper").
	send([]buildinfo.Component{
		{Component: "helper", Status: "different"},
		{Component: "host_agent", Installed: hostClean, Status: "installed_only"},
		{Component: "guest_agent", VM: "helper", Running: guestOld, Status: "reported", SourceDiffers: true},
	})
	fs := m.findings()
	if len(fs) != 2 {
		t.Fatalf("expected 2 distinct findings for host helper and VM helper, got %+v", fs)
	}
	if fs[0].id() == fs[1].id() {
		t.Fatalf("duplicate finding IDs: %q", fs[0].id())
	}

	// Clearing the host helper must NOT clear or misjudge the VM named "helper".
	send([]buildinfo.Component{
		{Component: "helper", Status: "matching"},
		{Component: "host_agent", Installed: hostClean, Status: "installed_only"},
		{Component: "guest_agent", VM: "helper", Running: guestOld, Status: "reported", SourceDiffers: true},
	})
	fs = m.findings()
	if len(fs) != 1 || fs[0].Screen != screenMachines || fs[0].Key != "helper" {
		t.Fatalf("clearing host helper left wrong findings: %+v", fs)
	}

	// Clearing the VM "helper" clears the remaining finding cleanly.
	send([]buildinfo.Component{
		{Component: "helper", Status: "matching"},
		{Component: "host_agent", Installed: hostClean, Status: "installed_only"},
		{Component: "guest_agent", VM: "helper", Running: hostClean, Status: "reported", SourceDiffers: false},
	})
	if len(m.findings()) != 0 {
		t.Fatalf("expected all findings cleared, got %+v", m.findings())
	}
}

func TestBuildFindingJumpThroughAsyncRefresh(t *testing.T) {
	// 1. Host build jump completes async host refresh without a row-lookup error.
	m := testModel()
	m.rep = &app.ReportData{Builds: []buildinfo.Component{{Component: "daemon_router", Status: "different"}}}
	m.gotoSection(screenHome, sectionIndex(screenHome, "Attention"))
	a := press(m, "\r")
	if a == nil || m.mode != modeHost {
		t.Fatalf("host build jump: mode=%v act=%+v", m.mode, a)
	}
	m.result(dashResult{act: *a, resp: &helperipc.Response{}, host: hostModel().host})
	if m.status != "" {
		t.Errorf("unexpected status after host build jump refresh: %q", m.status)
	}

	// 2. Guest build jump temporarily clears an active Machines search filter
	// and selects the target VM through completion of the async OpList refresh.
	vms := []helperipc.VMInfo{
		{Name: "alpha", State: helperipc.StateRunning},
		{Name: "debian", State: helperipc.StateRunning},
	}
	m = testModel()
	m.filter = "alpha"
	m.setVMs(vms)
	if v, ok := m.selected(); !ok || v.Name != "alpha" {
		t.Fatalf("setup filter did not narrow to alpha: %+v", m.vms)
	}
	m.rep = &app.ReportData{Builds: []buildinfo.Component{
		{Component: "host_agent", Installed: testBuildID("a", "clean"), Status: "installed_only"},
		{Component: "guest_agent", VM: "debian", Running: testBuildID("b", "clean"), Status: "reported", SourceDiffers: true},
	}}
	m.gotoSection(screenHome, sectionIndex(screenHome, "Attention"))
	a = press(m, "\r")
	if a == nil || a.Req.Op != helperipc.OpList || m.mode != modeList {
		t.Fatalf("guest build jump: mode=%v act=%+v", m.mode, a)
	}
	if m.filter != "" {
		t.Errorf("guest build jump did not clear Machines filter: %q", m.filter)
	}
	m.result(dashResult{act: *a, resp: &helperipc.Response{VMs: vms}})
	if v, ok := m.selected(); !ok || v.Name != "debian" {
		t.Fatalf("guest build jump selected %+v after async refresh, want debian", v)
	}
	if m.status != "" {
		t.Errorf("unexpected status after guest build jump refresh: %q", m.status)
	}
	// Esc goes back to Attention and restores the cleared Machines filter.
	press(m, "\x1b")
	if m.filter != "alpha" {
		t.Errorf("Back did not restore Machines filter: %q, want alpha", m.filter)
	}

	// 3. Guest build jump when debian is not in cached list yet: pendingJump selects it on async OpList arrival.
	m = testModel()
	m.filter = "alpha"
	m.setVMs([]helperipc.VMInfo{{Name: "alpha", State: helperipc.StateRunning}})
	m.rep = &app.ReportData{Builds: []buildinfo.Component{
		{Component: "host_agent", Installed: testBuildID("a", "clean"), Status: "installed_only"},
		{Component: "guest_agent", VM: "debian", Running: testBuildID("b", "clean"), Status: "reported", SourceDiffers: true},
	}}
	m.gotoSection(screenHome, sectionIndex(screenHome, "Attention"))
	a = press(m, "\r")
	if a == nil || a.Attention == nil || m.pendingJump == nil {
		t.Fatalf("expected pendingJump when VM not yet in cached list: act=%+v pending=%+v", a, m.pendingJump)
	}
	m.result(dashResult{act: *a, resp: &helperipc.Response{VMs: vms}})
	if v, ok := m.selected(); !ok || v.Name != "debian" {
		t.Fatalf("pendingJump selected %+v after async refresh, want debian", v)
	}
	if m.status != "" {
		t.Errorf("unexpected status after pendingJump refresh: %q", m.status)
	}
}

func TestGuestBuildActivityRespectsProjectScope(t *testing.T) {
	m := homeModel(t)
	// homeModel has projects:
	//   app:  web (vm), db (vm)
	//   edge: web (vm), db.json (file)
	rep := &app.ReportData{
		At: time.Now(),
		VMs: []helperipc.VMInfo{
			{Name: "web", State: helperipc.StateRunning},
			{Name: "db", State: helperipc.StateRunning},
		},
		Builds: []buildinfo.Component{
			{Component: "daemon_router", Status: "different"},
			{Component: "host_agent", Installed: testBuildID("a", "clean"), Status: "installed_only"},
			{Component: "guest_agent", VM: "db", Running: testBuildID("b", "clean"), Status: "reported", SourceDiffers: true},
		},
	}
	m.result(dashResult{act: *reportAction(), resp: &helperipc.Response{}, rep: rep})

	hasTarget := func(scope homeScope, sub string) bool {
		m.setScope(scope)
		for _, r := range m.actList() {
			if strings.Contains(r.target, sub) {
				return true
			}
		}
		return false
	}

	appScope := homeScope{"/p/app/scuro.json", "app"}
	edgeScope := homeScope{"/p/edge/scuro.json", "edge"}
	if !hasTarget(appScope, "Guest Agent (db)") {
		t.Error("guest build finding for db missing from project app Activity")
	}
	if hasTarget(edgeScope, "Guest Agent (db)") {
		t.Error("guest build finding for db leaked into unrelated project edge Activity")
	}
	if !hasTarget(edgeScope, "Daemon Router") || !hasTarget(appScope, "Daemon Router") {
		t.Error("host build finding should remain visible in project-scoped Activity")
	}
}
