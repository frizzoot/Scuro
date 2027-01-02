package dashboard

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"scuro/internal/app"
	"scuro/internal/helperipc"
)

// exampleVMs answers like a daemon whose saved VMs are the access example.
func exampleVMs(t *testing.T) app.Backend {
	t.Helper()
	var pols []helperipc.VMPolicy
	var vms []helperipc.VMInfo
	for _, name := range []string{"api", "db", "web"} {
		data, err := os.ReadFile("../../examples/access/" + name + ".json")
		if err != nil {
			t.Fatal(err)
		}
		pols = append(pols, helperipc.VMPolicy{Name: name, Text: string(data)})
		vms = append(vms, helperipc.VMInfo{Name: name, State: helperipc.StateStopped})
	}
	return func(req helperipc.Request) (*helperipc.Response, error) {
		switch req.Op {
		case helperipc.OpPolicies:
			return &helperipc.Response{Policies: pols}, nil
		case helperipc.OpList:
			return &helperipc.Response{VMs: vms}, nil
		}
		t.Fatalf("unexpected request %s", req.Op)
		return nil, nil
	}
}

// exampleRecord is what project init saves for the access example.
const exampleRecord = `{"version":1,"members":[{"name":"api","file":"api.json"},{"name":"db","file":"db.json"},{"name":"web","file":"web.json"}],
 "routes":[{"from":"api","to":"db","port":5432},{"from":"web","to":"api","port":8080}],"host_exec":[]}`

// folderProject copies the access example into a directory that is a project.
func folderProject(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for _, name := range []string{"api", "db", "web"} {
		data, err := os.ReadFile("../../examples/access/" + name + ".json")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name+".json"), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	path := filepath.Join(dir, "scuro.json")
	if err := os.WriteFile(path, []byte(exampleRecord), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

// projectRunner runs dashboard actions as the dashboard loop would, until
// none follows.
func projectRunner(t *testing.T, m *dashModel, be app.Backend) func(*app.DashAction) {
	return func(a *app.DashAction) {
		t.Helper()
		if a == nil {
			t.Fatal("missing dashboard action", plainScreen(m))
		}
		for a != nil {
			var r dashResult
			switch a.Req.Op {
			case opProjects, opProjectCreate:
				r = runProjectAction(be, *a)
			case opProjectDelete:
				r = runProjectDelete(be, *a)
			default:
				r = runMembership(be, *a)
			}
			a = m.result(r)
		}
	}
}

func TestDashboardProjects(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	m := testModel()
	m.h = 40
	m.listSec = listRunning // the Machines screen shows running VMs only
	run := projectRunner(t, m, exampleVMs(t))
	run(m.gotoSection(screenHome, sectionIndex(screenHome, "Projects")))
	if !strings.Contains(plainScreen(m), "Press n to create one") {
		t.Fatal(plainScreen(m))
	}
	// A new project asks only for its name.
	if a := press(m, "nBad\r"); a != nil || m.mode == modeMenu {
		t.Fatal("invalid name accepted")
	}
	a := press(m, "napp\r")
	if a == nil || a.Req.Op != opProjectCreate || a.Req.Name != "app" {
		t.Fatalf("new project: %+v %s", a, plainScreen(m))
	}
	run(a)
	if _, err := os.Stat(filepath.Join(home, ".config/scuro/projects/app/scuro.json")); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(plainScreen(m), "None yet") || !screenRow(m, "Check Incomplete No members") || strings.Contains(m.keyHint(200), "c Connect") {
		t.Fatal(plainScreen(m))
	}
	for _, vm := range []string{"web", "api", "db"} {
		run(press(m, "a"))
		if m.mode != modeMenu || !strings.Contains(plainScreen(m), vm) {
			t.Fatal(plainScreen(m))
		}
		for i := range m.menu.items {
			if m.menu.items[i].label == vm {
				m.menu.sel = i
			}
		}
		run(press(m, "\r"))
	}
	// Until a list of every saved VM is read, no state is shown.
	if !screenRow(m, "Members 3 VMs") || !screenRow(m, "db VM - Off") || !m.wantAll() {
		t.Fatal(plainScreen(m))
	}
	m.result(dashResult{act: app.DashAction{Req: helperipc.Request{Op: helperipc.OpList, All: m.wantAll()}}, resp: &helperipc.Response{VMs: []helperipc.VMInfo{
		{Name: "api", State: helperipc.StateRunning}, {Name: "db", State: helperipc.StateStopped}, {Name: "web", State: helperipc.StateRunning}}}})
	for _, row := range []string{"Check Pass Checked 5 rules", "Members 2 running, 1 stopped", "Routes 2 listed", "web → api 8080 Yes Agreed Pass", "web VM Running Off Saved VM"} {
		if !screenRow(m, row) {
			t.Fatalf("missing %s: %s", row, plainScreen(m))
		}
	}
	// New VM from the project's page joins the project.
	press(m, "n")
	if m.runBack != modeView || m.nv.projectName != "app" || m.mode != modeLaunch {
		t.Fatal("New VM did not take the project", plainScreen(m))
	}
	press(m, "\x1b") // Esc: back to the project
	if m.mode != modeView || m.projectDetail == nil {
		t.Fatal(plainScreen(m))
	}
	run(press(m, "\x1b"))
	if !strings.Contains(plainScreen(m), "app") || !strings.Contains(plainScreen(m), "Pass") {
		t.Fatal(plainScreen(m))
	}

	// A directory project, opened by path, is read again with r.
	path := folderProject(t)
	run(press(m, "o"+filepath.Dir(path)+"\r"))
	if m.projectDetail == nil || m.projectDetail.Status != "Pass" {
		t.Fatal("cannot open by path", plainScreen(m))
	}
	data, err := os.ReadFile("../cli/testdata/access/db-host.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(filepath.Dir(path), "db.json"), data, 0600); err != nil {
		t.Fatal(err)
	}
	run(press(m, "r"))
	if !screenRow(m, "Check Fail 1 of 5 rules failed") || !screenRow(m, "db File On db.json") || !strings.Contains(plainScreen(m), "Host commands are on for db") {
		t.Fatal(plainScreen(m))
	}
	os.Remove(filepath.Join(filepath.Dir(path), "web.json"))
	run(press(m, "r"))
	if !strings.Contains(plainScreen(m), "web.json is missing") {
		t.Fatal(plainScreen(m))
	}
	run(press(m, "\x1b"))
	m.readOnly = true
	if a := press(m, "n"); a != nil || m.mode != modeView || readOnlyOps[opProjectCreate] || !readOnlyOps[opProjects] {
		t.Fatal("read-only project actions")
	}
}

func TestDashboardProjectAccept(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	path := folderProject(t)
	for _, name := range []string{"web", "db"} {
		data, err := os.ReadFile("../cli/testdata/access/" + name + "-direct.json")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(filepath.Dir(path), name+".json"), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	m := testModel()
	m.h = 40
	run := projectRunner(t, m, nil)
	run(m.gotoSection(screenHome, sectionIndex(screenHome, "Projects")))
	run(m.openProject(path))
	if !screenRow(m, "Check Fail") || !screenRow(m, "web → db 5432 No Agreed Fail Not listed in the project") ||
		!strings.Contains(plainScreen(m), "does not list the route from web to db") || !strings.Contains(m.keyHint(200), "A Review Project Changes") {
		t.Fatal(plainScreen(m))
	}
	run(press(m, "A"))
	if m.mode != modeMenu || !strings.Contains(plainScreen(m), "Added web to db on port 5432") {
		t.Fatal(plainScreen(m))
	}
	if a := press(m, "\r"); a != nil {
		t.Fatal("the confirmation did not default to Cancel")
	}
	run(press(m, "A"))
	plainScreen(m) // the dashboard draws the changes before the next key
	run(press(m, "j\r"))
	if m.projectDetail == nil || m.projectDetail.Status != "Pass" || strings.Contains(m.keyHint(200), "A Review Project Changes") || strings.Contains(plainScreen(m), "PROBLEMS") {
		t.Fatal(plainScreen(m))
	}
}

// screenRow reports whether a line of the screen holds these words in this
// order, whatever the spaces between them.
func screenRow(m *dashModel, words string) bool {
	for _, l := range strings.Split(plainScreen(m), "\n") {
		if strings.Contains(strings.Join(strings.Fields(l), " "), words) {
			return true
		}
	}
	return false
}

func TestDashboardProjectConnect(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	path := folderProject(t)
	m := testModel()
	m.h = 40
	run := projectRunner(t, m, nil)
	run(m.gotoSection(screenHome, sectionIndex(screenHome, "Projects")))
	run(m.openProject(path))
	press(m, "c")
	if m.mode != modeMenu || len(m.menu.items) != 3 {
		t.Fatal(plainScreen(m))
	}
	press(m, "j\r") // db
	if len(m.menu.items) != 2 || m.menu.items[1].label != "web" {
		t.Fatal(plainScreen(m))
	}
	press(m, "j\r") // web
	if a := press(m, "70000\r"); a != nil || !m.statusE {
		t.Fatal("port out of range accepted")
	}
	press(m, "c")
	press(m, "j\r")
	a := press(m, "j\r9000\r")
	if a == nil || a.Req.Op != opProjectConnect || strings.Join(a.Argv, " ") != "db web 9000" {
		t.Fatalf("%+v", a)
	}
	run(a)
	if m.projectDetail == nil || m.projectDetail.Status != "Pass" || !screenRow(m, "db → web 9000 Yes Agreed Pass") {
		t.Fatal(plainScreen(m))
	}
	press(m, "x")
	if m.mode != modeMenu || len(m.menu.items) != 3 {
		t.Fatal(plainScreen(m))
	}
	for i := range m.menu.items {
		if strings.HasPrefix(m.menu.items[i].label, "db to web") {
			m.menu.sel = i
		}
	}
	if a := press(m, "\r"); a != nil || !strings.Contains(plainScreen(m), "Remove the route from the policy of db and db from the listen rule of web") {
		t.Fatal("disconnected without a confirmation", plainScreen(m))
	}
	if a := press(m, "\r"); a != nil { // Cancel is the default
		t.Fatal("the confirmation did not default to Cancel")
	}
	press(m, "x")
	for i := range m.menu.items {
		if strings.HasPrefix(m.menu.items[i].label, "db to web") {
			m.menu.sel = i
		}
	}
	press(m, "\r")
	run(press(m, "j\r"))
	if m.projectDetail.Status != "Pass" || screenRow(m, "db → web 9000") {
		t.Fatal(plainScreen(m))
	}
	// A directory of policy files cannot be renamed from here.
	if strings.Contains(m.keyHint(200), "R Rename") || press(m, "R") != nil || m.mode != modeView || !m.statusE {
		t.Fatal("offered to rename a directory project")
	}
}

// A route that both policies open and the project does not list can be
// disconnected: it comes first, marked as not listed.
func TestDashboardDisconnectUnlisted(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	path := folderProject(t)
	for _, name := range []string{"web", "db"} {
		data, err := os.ReadFile("../cli/testdata/access/" + name + "-direct.json")
		if err != nil {
			t.Fatal(err)
		}
		os.WriteFile(filepath.Join(filepath.Dir(path), name+".json"), data, 0600)
	}
	m := testModel()
	m.h = 40
	run := projectRunner(t, m, nil)
	run(m.gotoSection(screenHome, sectionIndex(screenHome, "Projects")))
	run(m.openProject(path))
	keys := m.keyHint(200)
	if !strings.Contains(keys, "x Disconnect") || !strings.Contains(keys, "A Review Project Changes") {
		t.Fatal(keys)
	}
	press(m, "x")
	if m.mode != modeMenu || m.menu.items[0].label != "web to db on port 5432" || m.menu.items[0].note != "Not listed. Both policies allow it" {
		t.Fatalf("%+v", m.menu.items)
	}
	press(m, "\r")
	run(press(m, "j\r"))
	if m.projectDetail == nil || m.projectDetail.Status != "Pass" {
		t.Fatal(plainScreen(m))
	}
}

// A long list of changes scrolls above the choices, which stay in view, and
// Accept waits until every change was shown.
func TestDashboardAcceptReviewScrolls(t *testing.T) {
	m, run := acceptReview(t)
	screen := plainScreen(m)
	if m.mode != modeMenu || !strings.Contains(screen, "Lines 1 to") || !strings.Contains(screen, "of 28. PgDn shows more") || !strings.Contains(screen, "Accept") {
		t.Fatal(screen)
	}
	if a := press(m, "j\r"); a != nil || !m.statusE {
		t.Fatal("accepted before every change was shown")
	}
	plainScreen(m)
	for i := 0; i < 5 && !m.menu.infoSeen; i++ {
		press(m, "\x1b[6~") // PgDn
		plainScreen(m)
	}
	if !strings.Contains(plainScreen(m), "of 28") || strings.Contains(plainScreen(m), "PgDn shows more") || m.menu.sel != 1 {
		t.Fatal(plainScreen(m))
	}
	a := press(m, "\r")
	if a == nil || len(a.Argv) != 1 {
		t.Fatalf("%+v", a)
	}
	run(a)
	if m.projectDetail == nil || m.projectDetail.Status != "Pass" {
		t.Fatal(plainScreen(m))
	}
}

// End shows the last lines, but the lines it jumps over still have to be
// shown before Accept.
func TestDashboardAcceptReviewEnd(t *testing.T) {
	m, _ := acceptReview(t)
	plainScreen(m)
	press(m, "\x1b[F") // End
	if screen := plainScreen(m); !strings.Contains(screen, "of 28. PgUp shows lines not seen yet") {
		t.Fatal(screen)
	}
	if a := press(m, "j\r"); a != nil || !m.statusE {
		t.Fatal("accepted with lines not shown")
	}
	// The refusal shows the first line not seen yet.
	if screen := plainScreen(m); !strings.Contains(screen, "Lines 12 to") {
		t.Fatal(screen)
	}
	if a := press(m, "\r"); a == nil || len(a.Argv) != 1 {
		t.Fatalf("%+v", a)
	}
}

// An entry counts as seen once all of its lines were shown at one width.
func TestMenuInfoShownWhole(t *testing.T) {
	mu := menuState{info: []string{"a", "b", "c"}}
	wide := []int{0, 0, 1, 1, 1, 2} // the entry of each line
	mu.markShown(40, wide, 0, 2)
	mu.markShown(40, wide, 4, 6) // lines 2 and 3 jumped over
	if mu.infoSeen || mu.infoNext != 2 || !mu.infoDone[0] || mu.infoDone[1] || !mu.infoDone[2] {
		t.Fatalf("%+v", mu)
	}
	mu.markShown(40, wide, 2, 3) // half of entry 1, then a new width
	narrow := []int{0, 1, 2}
	mu.markShown(80, narrow, 0, 1)
	if mu.infoSeen || mu.infoNext != 1 {
		t.Fatalf("%+v", mu)
	}
	mu.markShown(80, narrow, 1, 2)
	if !mu.infoSeen {
		t.Fatalf("%+v", mu)
	}
}

// acceptReview opens a project whose policies allow 28 routes it does not
// list, and presses A, at 80x24.
func acceptReview(t *testing.T) (*dashModel, func(*app.DashAction)) {
	t.Helper()
	t.Setenv("HOME", t.TempDir())
	dir := t.TempDir()
	var routes, listen []string
	for port := 9001; port <= 9028; port++ {
		routes = append(routes, fmt.Sprintf(`{"to":"database-with-a-long-name","port":%d}`, port))
		listen = append(listen, fmt.Sprintf(`{"port":%d,"from":["web"]}`, port))
	}
	head := `{"version":1,"image":{"min_tier":"native"},"resources":{"vcpus":1,"memory_mib":512},"gpu":{"mode":"none"},`
	os.WriteFile(filepath.Join(dir, "web.json"), []byte(head+`"name":"web","network":{"routes":[`+strings.Join(routes, ",")+`]}}`), 0600)
	os.WriteFile(filepath.Join(dir, "db.json"), []byte(head+`"name":"database-with-a-long-name","network":{"listen":[`+strings.Join(listen, ",")+`]}}`), 0600)
	path := filepath.Join(dir, "scuro.json")
	os.WriteFile(path, []byte(`{"version":1,"members":[{"name":"database-with-a-long-name","file":"db.json"},{"name":"web","file":"web.json"}],"routes":[],"host_exec":[]}`), 0600)
	m := testModel()
	m.w, m.h = 80, 24
	run := projectRunner(t, m, nil)
	run(m.gotoSection(screenHome, sectionIndex(screenHome, "Projects")))
	run(m.openProject(path))
	run(press(m, "A"))
	return m, run
}

// Use Project waits for the project's read, and Home never selects a
// project it cannot read.
func TestUseProjectNeedsARead(t *testing.T) {
	m := homeModel(t)
	m.gotoSection(screenHome, sectionIndex(screenHome, "Projects"))
	const path = "/q/other/scuro.json"
	m.projectPath, m.projectDetail = path, nil
	press(m, "p")
	if m.scope.path != "" || !strings.Contains(m.status, "not read yet") {
		t.Fatalf("before the read: scope %q status %q", m.scope.path, m.status)
	}
	m.projectDetail = &app.ProjectResult{Name: "other", Path: path, Problem: "cannot open the file"}
	press(m, "p")
	if m.scope.path != "" || !strings.Contains(m.status, "cannot be read") {
		t.Fatalf("unreadable: scope %q status %q", m.scope.path, m.status)
	}
	m.projectDetail = &app.ProjectResult{Name: "other", Path: path, Members: []app.MemberState{{Kind: "vm", Name: "web"}}}
	press(m, "p")
	if m.scope.path != path || m.mode != modeInventory {
		t.Fatalf("read: scope %q mode %v", m.scope.path, m.mode)
	}
}

// The project list waits for the index on a cold start and says so.
func TestScopePickerReadsTheIndexFirst(t *testing.T) {
	m := testModel()
	press(m, "m")
	a := press(m, "p")
	if a == nil || a.Req.Op != opReport || m.mode != modeMenu || !strings.Contains(m.menu.items[0].note, "Reading the projects") {
		t.Fatalf("cold: %+v %v %+v", a, m.mode, m.menu.items)
	}
	m.result(dashResult{act: *reportAction(), resp: &helperipc.Response{}, rep: &app.ReportData{At: time.Now()},
		projects: []app.ProjectResult{{Name: "lab", Path: "/p/lab/scuro.json"}}})
	if m.mode != modeMenu || len(m.menu.items) != 2 || m.menu.items[1].label != "lab" {
		t.Fatalf("after the index: %v %+v", m.mode, m.menu.items)
	}
	press(m, "\x1b")
	if m.mode != modeMessages {
		t.Fatalf("back: %v", m.mode)
	}
	m.result(dashResult{act: *reportAction(), resp: &helperipc.Response{}, rep: &app.ReportData{At: time.Now()}, projects: []app.ProjectResult{}})
	press(m, "p")
	if !strings.Contains(m.menu.items[0].note, "No projects yet") {
		t.Fatalf("empty: %+v", m.menu.items)
	}
}

func TestExternalProjectRefresh(t *testing.T) {
	m := homeModel(t)
	p := m.homeIndex[0]
	p.Path = "/external/other/scuro.json"
	p.Name = "other"
	m.gotoSection(screenHome, sectionIndex(screenHome, "Projects"))
	m.result(dashResult{act: *m.openProject(p.Path), resp: &helperipc.Response{}, projects: []app.ProjectResult{p}})
	press(m, "p")
	m.gotoSection(screenHome, sectionIndex(screenHome, "Attention"))
	if m.scope.path != p.Path || m.projectPath != "" {
		t.Fatal("unexpected scope")
	}
	p.Members = nil
	m.setProjects(dashResult{act: *m.scopeCheck(), projects: []app.ProjectResult{p}})
	current, _ := m.scopeProject()
	if len(current.Members) != 0 {
		t.Errorf("scope still has %d old members after new check", len(current.Members))
	}
}

func TestProjectScope(t *testing.T) {
	m := homeModel(t)
	m.w, m.h = 60, 16
	m.setScope(homeScope{"/p/edge/scuro.json", "edge"})
	if !strings.Contains(plainScreen(m), "Project: edge") {
		t.Error("active project invisible at 60 columns")
	}
	m.gotoSection(screenHome, sectionIndex(screenHome, "Projects"))
	ex := app.ProjectResult{Path: "/external/new/scuro.json", Name: "new", Status: "Pass"}
	m.result(dashResult{act: *m.openProject(ex.Path), projects: []app.ProjectResult{ex}})
	press(m, "p")
	if msg := m.scopeGone(); msg != "" {
		t.Errorf("Use Project after Open Directory: %s", msg)
	}
}
