package dashboard

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"scuro/internal/app"
	"scuro/internal/helperipc"
)

func TestProjectMembershipDashboard(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	m := testModel()
	m.h = 34
	be := func(req helperipc.Request) (*helperipc.Response, error) {
		switch req.Op {
		case helperipc.OpList:
			if !req.All {
				t.Fatal("picker omits stopped VMs")
			}
			return &helperipc.Response{VMs: []helperipc.VMInfo{{Name: "old", State: helperipc.StateStopped}}}, nil
		case helperipc.OpPolicies:
			return &helperipc.Response{Policies: []helperipc.VMPolicy{{Name: "old", Text: strings.ReplaceAll(polBase, `"web"`, `"old"`)}}}, nil
		default:
			t.Fatalf("unexpected request %s", req.Op)
			return nil, nil
		}
	}
	run := projectRunner(t, m, be)
	run(m.gotoSection(screenHome, sectionIndex(screenHome, "Projects")))
	run(press(m, "nlab\r"))
	run(press(m, "a"))
	if m.mode != modeMenu || !strings.Contains(plainScreen(m), "old") {
		t.Fatal(plainScreen(m))
	}
	run(press(m, "\r"))
	if len(m.projectDetail.Members) != 1 || m.projectDetail.Members[0].Kind != "vm" {
		t.Fatal(plainScreen(m))
	}
	if a := press(m, "a"); a == nil {
		t.Fatal("no VM list")
	} else if m.result(runMembership(be, *a)); m.mode == modeMenu || !strings.Contains(m.status, "No other saved VMs") {
		t.Fatal(plainScreen(m))
	}
	run(press(m, "Rrenamed\r"))
	if m.projectDetail.Name != "renamed" {
		t.Fatal(plainScreen(m))
	}
	m.readOnly = true
	for _, key := range []string{"a", "n", "c", "x", "d", "A", "R"} {
		if a := press(m, key); a != nil || m.mode != modeView {
			t.Fatal("read-only edit", key)
		}
	}
	m.readOnly = false
	press(m, "d\r")
	if a := press(m, "\r"); a != nil || len(m.projectDetail.Members) != 1 {
		t.Fatal("removal confirmation did not default to cancel")
	}
	press(m, "d\r")
	run(press(m, "j\r"))
	if len(m.projectDetail.Members) != 0 || m.projectDetail.Status != "Incomplete" {
		t.Fatal(plainScreen(m))
	}
}

// A clone asks for a project only when there is one. A policy copy never
// joins a project.
func TestDashboardCloneProjectSelection(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	path, err := app.CreateEmptyProject("lab")
	if err != nil {
		t.Fatal(err)
	}
	m := testModel()
	scan := press(m, "ccopy\r")
	if scan == nil || scan.Req.Op != opProjectChoices {
		t.Fatal(scan)
	}
	m.result(runMembership(nil, *scan))
	if m.menu.items[0].label != "No Project" {
		t.Fatal(plainScreen(m))
	}
	if a := press(m, "\x1b"); a != nil || m.busy != "" {
		t.Fatal("escape cloned")
	}
	scan = press(m, "ccopy\r")
	m.result(runMembership(nil, *scan))
	a := press(m, "j\r")
	if a == nil || !a.Local || a.Req.Op != helperipc.OpClone || a.Project != path || a.Req.Label != "copy" || a.Req.NewName != "" {
		t.Fatal(a)
	}
	m = polModel(t, polBase, "", false)
	if a := press(m, "ccopy\r"); a == nil || a.Req.Op != opPolicyWrite {
		t.Fatal(a)
	}
}

// A clone that joins a project is saved first. A failure to join leaves
// the clone saved and says so.
func TestDashboardCloneJoins(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	path, err := app.CreateEmptyProject("lab")
	if err != nil {
		t.Fatal(err)
	}
	cloned := false
	be := func(req helperipc.Request) (*helperipc.Response, error) {
		switch req.Op {
		case helperipc.OpClone:
			cloned = true
			return &helperipc.Response{}, nil
		case helperipc.OpPolicies:
			if !cloned {
				return &helperipc.Response{}, nil
			}
			return &helperipc.Response{Policies: []helperipc.VMPolicy{{Name: "copy", Text: strings.ReplaceAll(polBase, `"web"`, `"copy"`)}}}, nil
		}
		t.Fatalf("unexpected request %s", req.Op)
		return nil, nil
	}
	a := app.DashAction{Local: true, Project: path, Req: helperipc.Request{Op: helperipc.OpClone, Name: "web", NewName: "copy"}}
	r := runMembership(be, a)
	if r.err != nil || !cloned || len(r.projectIssues) != 0 || !app.ReadProject(path, be).IsVMMember("copy") {
		t.Fatal(r.err, r.projectIssues)
	}
	a.Req.NewName = "other"
	r = runMembership(be, a)
	if r.err != nil || len(r.projectIssues) != 1 || !strings.Contains(r.projectIssues[0], "saved without a project") {
		t.Fatal(r.err, r.projectIssues)
	}
}

func TestVMProjectOverview(t *testing.T) {
	m := detailModel()
	a := m.openInfo()
	var rows []app.ProjectResult
	for _, name := range []string{"one", "two", "files"} {
		kind := "vm"
		if name == "files" {
			kind = "file"
		}
		rows = append(rows, app.ProjectResult{Name: name, Members: []app.MemberState{{Name: "web", Kind: kind}}})
	}
	m.result(dashResult{act: *a, resp: &helperipc.Response{Info: m.info}, projects: rows})
	if strings.Join(m.vmProjects, ",") != "one,two" || !strings.Contains(plainScreen(m), "Projects") {
		t.Fatal(plainScreen(m))
	}
	if projectInputPath("lab") != "./lab" {
		t.Fatal("relative path could resolve to a personal project")
	}
}

// Removing a member that keeps access asks with what stays allowed, offers
// the member's routes to disconnect first, and removes only what was
// reviewed.
func TestDashboardMemberRemovalReview(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	path := folderProject(t)
	m := testModel()
	m.w, m.h = 120, 40
	run := projectRunner(t, m, nil)
	run(m.gotoSection(screenHome, sectionIndex(screenHome, "Projects")))
	run(m.openProject(path))
	ask := func() {
		t.Helper()
		press(m, "d")
		for i, it := range m.menu.items {
			if it.label == "api" {
				m.menu.sel = i
			}
		}
		press(m, "\r")
		plainRender(m)
	}
	ask()
	info := strings.Join(m.menu.info, "\n")
	if m.mode != modeMenu || m.menu.sel != 0 || !strings.Contains(info, "2 connections stay allowed") ||
		!strings.Contains(info, "Still Allowed: api to db on port 5432, by both policies") || !strings.Contains(info, "web to api on port 8080") {
		t.Fatalf("review:\n%s", plainScreen(m))
	}
	// Review Connections lists only the routes of api.
	m.menu.sel = 1
	if m.menu.items[1].label != "Review Connections" {
		t.Fatalf("choices %+v", m.menu.items)
	}
	press(m, "\r")
	if m.mode != modeMenu || m.menu.title != "Disconnect" || len(m.menu.items) != 2 {
		t.Fatalf("routes of api: %+v", m.menu.items)
	}
	press(m, "\x1b")
	// A policy changed after the question: nothing is removed.
	ask()
	m.menu.sel = 2
	a := press(m, "\r")
	if a == nil || a.Req.Op != opProjectRemove || len(a.Argv) == 0 {
		t.Fatalf("remove: %+v", a)
	}
	if err := os.Remove(filepath.Join(filepath.Dir(path), "web.json")); err != nil {
		t.Fatal(err)
	}
	run(a)
	if !m.statusE || !strings.Contains(m.status, "changed while the question was open") || len(m.projectDetail.Members) != 3 {
		t.Fatalf("stale review: %q\n%s", m.status, plainScreen(m))
	}
	// Asked again with what stays now, the removal goes ahead.
	ask()
	if !strings.Contains(strings.Join(m.menu.info, "\n"), "Unknown: web to api on port 8080") {
		t.Fatalf("new review: %q", m.menu.info)
	}
	m.menu.sel = len(m.menu.items) - 1
	run(press(m, "\r"))
	if len(m.projectDetail.Members) != 2 || m.statusE {
		t.Fatalf("removal: %q\n%s", m.status, plainScreen(m))
	}
}

// d on the Projects list and D on an open project ask about deleting the
// project with what goes and what stays. A review that is no longer true
// deletes nothing, and a project directory elsewhere is never deleted.
func TestDashboardProjectDelete(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	path, err := app.CreateEmptyProject("lab")
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Dir(path)
	if err := os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("notes\n"), 0600); err != nil {
		t.Fatal(err)
	}
	m := testModel()
	m.w, m.h = 120, 40
	run := projectRunner(t, m, nil)
	run(m.gotoSection(screenHome, sectionIndex(screenHome, "Projects")))
	ask := func(key string) {
		t.Helper()
		press(m, key)
		plainRender(m)
		if m.mode != modeMenu || m.menu.sel != 0 || m.menu.items[0].label != "Cancel" {
			t.Fatalf("question:\n%s", plainScreen(m))
		}
	}
	ask("d")
	info := strings.Join(m.menu.info, "\n")
	for _, want := range []string{"Deleted: The project file ~/.config/scuro/projects/lab/scuro.json", "Directory: ~/.config/scuro/projects/lab. Kept, with 1 other file: notes.txt",
		"Kept: Every VM, with its saved policy, vault and disk", "Access: Unchanged. Deleting a project changes no policy"} {
		if !strings.Contains(info, want) {
			t.Fatalf("review lacks %q:\n%s", want, plainScreen(m))
		}
	}
	if m.menu.title != "Delete the project lab?" || m.menu.items[1].label != "Delete Project" || !m.menu.items[1].danger {
		t.Fatalf("question %q %+v", m.menu.title, m.menu.items)
	}
	// A file added after the question: nothing is deleted.
	m.menu.sel = 1
	a := press(m, "\r")
	if a == nil || a.Req.Op != opProjectDelete || len(a.Argv) == 0 {
		t.Fatalf("delete: %+v", a)
	}
	if err := os.WriteFile(filepath.Join(dir, "later.txt"), []byte("later\n"), 0600); err != nil {
		t.Fatal(err)
	}
	run(a)
	if !m.statusE || !strings.Contains(m.status, "changed while the question was open") {
		t.Fatalf("stale review: %q", m.status)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatal("a stale review deleted the project:", err)
	}
	// Asked again, the deletion goes ahead.
	ask("d")
	m.menu.sel = 1
	run(press(m, "\r"))
	if m.statusE || !strings.Contains(m.status, "Deleted the project lab") || !strings.Contains(m.status, "Its directory stays with the other files") || len(m.projects) != 0 {
		t.Fatalf("deletion: %q\n%s", m.status, plainScreen(m))
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("the project file is still there:", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "notes.txt")); err != nil {
		t.Fatal("another file was deleted:", err)
	}

	// D on an open personal project asks the same question.
	if _, err := app.CreateEmptyProject("other"); err != nil {
		t.Fatal(err)
	}
	run(m.viewAction(viewProjects))
	run(press(m, "\r"))
	ask("D")
	if m.menu.title != "Delete the project other?" {
		t.Fatalf("question %q", m.menu.title)
	}
	press(m, "\x1b")

	// A directory elsewhere is only opened, never deleted.
	folder := folderProject(t)
	run(m.openProject(folder))
	press(m, "D")
	if m.mode == modeMenu || !strings.Contains(m.status, "Only a personal project can be deleted") {
		t.Fatalf("directory project: %q\n%s", m.status, plainScreen(m))
	}
	if _, err := os.Stat(folder); err != nil {
		t.Fatal(err)
	}
}
