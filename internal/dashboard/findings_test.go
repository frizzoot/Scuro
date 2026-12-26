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
