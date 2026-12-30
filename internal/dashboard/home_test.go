package dashboard

import (
	"errors"
	"strings"
	"testing"

	"scuro/internal/app"
	"scuro/internal/helperipc"
)

// homeModel is a dashboard on Home with the report fixtures and two projects
// that share the VM web: "app" (web and db) and "edge" (web and a file).
func homeModel(t *testing.T) *dashModel {
	t.Helper()
	m := testModel()
	m.h = 30
	rep, err := app.ReadReport(reportTestDeps())
	if err != nil {
		t.Fatal(err)
	}
	// Attention tests need a kernel finding even on a fully provisioned host.
	rep.Kernels = []app.KernelInfo{{Kind: "cpu", Error: "not found"}}
	projects := []app.ProjectResult{
		{Name: "app", Path: "/p/app/scuro.json", Members: []app.MemberState{{Name: "web", Kind: "vm"}, {Name: "db", Kind: "vm"}}},
		{Name: "edge", Path: "/p/edge/scuro.json", Members: []app.MemberState{{Name: "web", Kind: "vm"}, {Name: "db", Kind: "file", File: "db.json"}}},
	}
	m.gotoSection(screenHome, 0)
	m.result(dashResult{act: *reportAction(), resp: &helperipc.Response{}, rep: rep, projects: projects})
	return m
}

func rowOf(rows []app.ReportLine, name string) app.ReportLine {
	for _, r := range rows {
		if r.Resource == name {
			return r
		}
	}
	return app.ReportLine{}
}

func TestHomeProjectSelection(t *testing.T) {
	m := homeModel(t)
	all := m.inventoryRows()
	if all[0].Resource != "Projects" || all[0].Count != 2 || all[0].Detail != "3 VM members, 1 file" {
		t.Fatalf("Projects row: %+v", all[0])
	}
	if len(all) != 1+len(app.ReportSummary(m.rep)) {
		t.Fatalf("%d rows", len(all))
	}
	if !strings.Contains(plainScreen(m), "Project: All") || !strings.Contains(plainScreen(m), "VISIBILITY") {
		t.Fatal(plainScreen(m))
	}
	// p lists All and both projects; choosing edge filters every count.
	press(m, "p")
	if m.mode != modeMenu || len(m.menu.items) != 3 || m.menu.items[2].label != "edge" || m.menu.items[2].note != "/p/edge" {
		t.Fatalf("picker: %v %+v", m.mode, m.menu.items)
	}
	press(m, "\x1b[B\x1b[B\r")
	if m.mode != modeInventory || m.scope.path != "/p/edge/scuro.json" || !strings.Contains(plainScreen(m), "Project: edge") {
		t.Fatalf("after choosing: %v %+v\n%s", m.mode, m.scope, plainScreen(m))
	}
	rows := m.inventoryRows()
	// A file member that shares a VM's name never makes that VM a member.
	if r := rowOf(rows, "Machines"); r.Count != 1 || r.Detail != "1 running" {
		t.Errorf("Machines in edge: %+v", r)
	}
	if r := rowOf(rows, "Vaults"); r.Count != 0 || !r.Complete {
		t.Errorf("db's vault is not edge's: %+v", r)
	}
	if r := rowOf(rows, "Images"); r.Count != 1 {
		t.Errorf("Images used by edge's VMs: %+v", r)
	}
	if r := rowOf(rows, "Routes"); r.Count != 1 || !strings.Contains(r.Detail, "1 outside") {
		t.Errorf("Routes touching web: %+v", r)
	}
	for _, name := range []string{"Guest Kernels", "Secrets", "GPUs"} {
		if r := rowOf(rows, name); r.Complete || r.CountText() != "?" || r.Detail != hostWide {
			t.Errorf("%s is not shown as a zero or a host total: %+v", name, r)
		}
	}
	// app has both VMs: the shared VM web is counted once.
	m.setScope(homeScope{"/p/app/scuro.json", "app"})
	if r := rowOf(m.inventoryRows(), "Machines"); r.Count != 2 {
		t.Errorf("Machines in app: %+v", r)
	}
	if r := rowOf(m.inventoryRows(), "Vaults"); r.Count != 1 {
		t.Errorf("Vaults in app: %+v", r)
	}
	// Attention keeps the image error (base is used by app's VMs? no: old is
	// used by none), so only host-wide items and app's own remain.
	for _, a := range m.attention() {
		if a.Kind == "Image" && a.Name == "old" {
			t.Errorf("an image no member uses is in app's Attention: %+v", a)
		}
		if a.Kind == "Policy" {
			t.Errorf("a policy file outside the project is in app's Attention: %+v", a)
		}
	}
	// A project that is no longer listed stays selected and says so.
	m.result(dashResult{act: *reportAction(), resp: &helperipc.Response{}, rep: m.rep, projects: []app.ProjectResult{}})
	if out := plainScreen(m); !strings.Contains(out, "is no longer listed") || strings.Contains(out, "RESOURCE") {
		t.Errorf("vanished project:\n%s", out)
	}
	// A delete made here returns to All and says why.
	m.result(dashResult{act: app.DashAction{Req: helperipc.Request{Op: opProjectDelete, Name: "/p/app/scuro.json"}}, resp: &helperipc.Response{}})
	if m.scope.path != "" || !strings.Contains(m.status, "deleted") {
		t.Errorf("after delete: %+v %q", m.scope, m.status)
	}
}

func TestHomeReportTimeAndFreshness(t *testing.T) {
	m := homeModel(t)
	clock := m.set.clock(m.rep.At)
	out := plainScreen(m)
	rows := strings.Split(out, "\n")
	if !strings.Contains(rows[0], clock) || strings.Contains(rows[2], "Report "+clock) {
		t.Fatalf("report time should appear in row 1 without duplicating in row 3:\n%s", out)
	}
	// A failed refresh shows at once, above the older rows, on both sections.
	m.result(dashResult{act: *reportAction(), resp: &helperipc.Response{}, err: errors.New("daemon down")})
	if out := plainScreen(m); !strings.Contains(out, "Refresh failed. Showing "+clock) || !strings.Contains(out, "Machines") {
		t.Errorf("Inventory:\n%s", out)
	}
	m.gotoSection(screenHome, sectionIndex(screenHome, "Attention"))
	if out := plainScreen(m); !strings.Contains(out, "Refresh failed. Showing "+clock) || !strings.Contains(out, "LEVEL") {
		t.Errorf("Attention:\n%s", out)
	}
}

func TestHomeJumpAndBack(t *testing.T) {
	m := homeModel(t)
	m.filter = "web"
	m.setVMs(m.allVMs)
	// Attention › Machine clears the filter, Esc goes back and restores it.
	m.gotoSection(screenHome, sectionIndex(screenHome, "Attention"))
	at := -1
	for i, a := range m.attention() {
		if a.Kind == "Image" {
			at = i
		}
	}
	m.viewSel[viewAttention] = at
	press(m, "\r")
	if g, _ := m.place(); g != screenAssets || !strings.Contains(plainScreen(m), "From Attention · Esc Back") {
		t.Fatalf("jump: %d\n%s", g, plainScreen(m))
	}
	press(m, "\x1b")
	if g, s := m.place(); g != screenHome || screenSections[g][s].name != "Attention" || m.viewSel[viewAttention] != at {
		t.Fatalf("Esc: %d/%d sel %d", g, s, m.viewSel[viewAttention])
	}
	// Inventory › Machines, then a numbered screen: the way back is dropped
	// and the Machines filter the user had is kept.
	m.gotoSection(screenHome, 0)
	m.repSel = 1 // Machines (after Projects)
	press(m, "\r")
	if g, _ := m.place(); g != screenMachines {
		t.Fatalf("Machines jump: %d", g)
	}
	press(m, "3")
	if len(m.backStack) != 0 || m.filter != "web" {
		t.Errorf("after 3: stack %d filter %q", len(m.backStack), m.filter)
	}
	// Projects row with a project selected opens that project.
	m.gotoSection(screenHome, 0)
	m.setScope(homeScope{"/p/app/scuro.json", "app"})
	m.repSel = 0
	if a := press(m, "\r"); a == nil || a.Req.Op != opProjects || m.projectPath != "/p/app/scuro.json" {
		t.Errorf("Projects row: %+v %q", a, m.projectPath)
	}
}

// The Routes breakdown has an Unavailable group, so the groups add up to
// the row's count.
func TestBreakdownRoutesUnavailable(t *testing.T) {
	m := homeModel(t)
	m.rep.Net = append(m.rep.Net, helperipc.VMNet{Name: "edge", Routes: []helperipc.NetRoute{{To: "old-db", Port: 5432}}})
	m.found = findingSet{}
	n := 0
	for _, g := range m.breakdown("Routes") {
		n += len(g.items)
	}
	if got := m.breakdownGroup("Routes", app.StatusUnavailable); len(got) != 1 || !strings.Contains(got[0].label, "old-db") {
		t.Errorf("Unavailable group: %+v", got)
	}
	if want := len(m.homeRoutes()); n != want {
		t.Errorf("breakdown has %d routes, the report %d", n, want)
	}
}
