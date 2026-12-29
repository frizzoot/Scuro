package dashboard

import (
	"strings"
	"testing"

	"scuro/internal/app"
	"scuro/internal/helperipc"
)

// VM Rules lists every VM whose policy this account reads, stopped ones
// too, with what the selected VM's rules give it; P, s and o act on it.
func TestVMRulesSection(t *testing.T) {
	m, _ := workerModel(t, polBase)
	m.net, m.netLoaded = []helperipc.VMNet{
		{Name: "web", Running: true, Routes: []helperipc.NetRoute{{To: "old-db", Port: 5432}}, HostPorts: []int{8080}},
		{Name: "worker", Listen: []helperipc.NetListen{{Port: 9000, From: []string{"old-job", "web"}}}},
	}, true
	m.w, m.h = 100, 30
	m.gotoSection(screenAccess, sectionIndex(screenAccess, "VM Rules"))
	out := plainRender(m)
	for _, want := range []string{"VM Rules", "Build Worker (worker)", "Stopped", "Saved for Next Start", "In Effect Now",
		"Outgoing", "2 routes, 1 destination unavailable", "Host Access", "1 port or range", "Host Commands", "Not allowed", "Network Activity"} {
		if !strings.Contains(out, want) {
			t.Errorf("VM Rules lacks %q:\n%s", want, out)
		}
	}
	t.Log(out)
	press(m, "\x1b[B")
	out = plainRender(m)
	if !strings.Contains(out, "2 routes, 1 caller unavailable") || !strings.Contains(out, "None while stopped") {
		t.Errorf("worker:\n%s", out)
	}
	// P reads the files again, for this VM; s asks for a file name.
	a := press(m, "P")
	if a == nil || a.Req.Op != opPolicyScan || m.polChooseFor == nil || m.polChooseFor.name != "worker" || m.polChooseFor.back != modeView {
		t.Fatalf("P: %+v %+v", a, m.polChooseFor)
	}
	m.result(dashResult{act: *a, resp: &helperipc.Response{}, pol: m.polFiles, live: m.polLive})
	if m.mode != modeMenu || !strings.Contains(m.menu.title, "Build Worker (worker)") {
		t.Fatalf("picker: %v %q", m.mode, m.menu.title)
	}
	press(m, "\x1b")
	if press(m, "s"); m.mode != modeText || !strings.Contains(m.text.prompt, "worker") {
		t.Fatalf("s: %v", m.mode)
	}
	a = press(m, "kept\r")
	if a == nil || a.Req.Op != opPolicyWrite || a.Argv[0] != "kept.json" || a.Argv[2] != personalPolicyDir() {
		t.Fatalf("save as: %+v", a)
	}
	// Read-only mode shows the rules and changes nothing.
	m.busy, m.readOnly = "", true
	if a := press(m, "s"); a != nil || m.mode == modeText {
		t.Fatalf("read-only s: %+v", a)
	}
	// o opens the VM's routes in Network.
	m.readOnly = false
	press(m, "o")
	if m.mode != modeNet || m.netSec != secRoutes || m.routeVM != "worker" {
		t.Fatalf("o: %v %d %q", m.mode, m.netSec, m.routeVM)
	}
}

// Enter on a row says what it means and leads to the VM's rules and
// route; f and the detail narrow the list to one VM or one destination.
func TestNetDetailAndFilter(t *testing.T) {
	m := detailModel()
	m.details = map[string]*helperipc.VMDetail{"web": m.info}
	m.gotoSection(screenAccess, sectionIndex(screenAccess, "Network Activity"))
	out := plainRender(m)
	if !strings.Contains(out, "Counted since each VM or the Scuro service started") {
		t.Errorf("header:\n%s", out)
	}
	for i, r := range m.netRows() {
		if r.dest == "db:5432" {
			m.viewSel[viewNetActivity] = i
		}
	}
	press(m, "\r")
	if m.mode != modeMenu || m.menu.title != "Network Activity Details" || m.menu.items[0].label != "Back" {
		t.Fatalf("Enter: %v %+v", m.mode, m.menu)
	}
	labels := []string{}
	for _, it := range m.menu.items {
		labels = append(labels, it.label)
	}
	if got := strings.Join(labels, ","); got != "Back,View VM Rules,View Route,Only This VM,Only This Destination" {
		t.Fatalf("items %s", got)
	}
	if info := strings.Join(m.menu.info, " "); !strings.Contains(info, "db does not accept this VM on port 5432") {
		t.Errorf("info %q", info)
	}
	plainRender(m)
	press(m, "\x1b[B\x1b[B\r") // View Route
	if m.mode != modeNet || m.routeVM != "web" {
		t.Fatalf("View Route: %v %q", m.mode, m.routeVM)
	}
	if r, ok := m.selectedRoute(); !ok || r.To != "db" || r.Port != 5432 {
		t.Errorf("selected %+v", r)
	}
	m.gotoSection(screenAccess, sectionIndex(screenAccess, "Network Activity"))
	press(m, "f")
	press(m, "\x1b[B\x1b[B\x1b[B\r") // Only This Destination
	for _, r := range m.netRows() {
		if r.dest != m.actDest {
			t.Errorf("filtered list shows %s", r.dest)
		}
	}
	if out := plainRender(m); !strings.Contains(out, "Showing destination ") {
		t.Errorf("filter note:\n%s", out)
	}
}

// v on a VM's Reach details opens its VM Rules.
func TestReachOpensVMRules(t *testing.T) {
	m, _ := workerModel(t, polBase)
	m.mode = modeList
	press(m, "\x1b[B") // worker
	press(m, "v")
	if m.mode != modeView || m.viewSec != viewVMRules {
		t.Fatalf("v: %v %d", m.mode, m.viewSec)
	}
	if r, ok := m.ruleSelected(); !ok || r.name != "worker" {
		t.Fatalf("selected %+v", r)
	}
}

// A rule that still names a VM this account cannot check needs review.
func TestUnavailableRouteNeedsReview(t *testing.T) {
	r := &app.ReportData{Net: []helperipc.VMNet{{Name: "web", Running: true, Routes: []helperipc.NetRoute{{To: "old-db", Port: 5432}}}}}
	var hit *finding
	for _, f := range deriveFindings(r, nil) {
		if f.Kind == "Route" {
			hit = &f
		}
	}
	if hit == nil || hit.Level != "Warning" || hit.Name != "web → old-db:5432" || hit.Key != "web>old-db:5432" || hit.Screen != screenNetwork {
		t.Fatalf("finding %+v", hit)
	}
}

// VM Rules says the host access is not known until the network rules are
// read, and P compares in read-only mode.
func TestVMRulesBeforeNetworkRead(t *testing.T) {
	m, _ := workerModel(t, polBase)
	m.w, m.h = 100, 30
	m.gotoSection(screenAccess, sectionIndex(screenAccess, "VM Rules"))
	r, ok := m.ruleSelected()
	if !ok {
		t.Fatal("no VM selected")
	}
	for _, l := range m.ruleLines(r) {
		if l[0] == "Host Access" && l[1] != "Not read yet" {
			t.Errorf("Host Access before the read: %q", l[1])
		}
	}
	m.readOnly = true
	if out := plainRender(m); !strings.Contains(out, "P Compare") || strings.Contains(out, "P Apply") {
		t.Errorf("read-only keys:\n%s", out)
	}
}

// Save Policy As on VM Rules stays on VM Rules; Policy Files selects the
// new file when it is opened.
func TestSaveRulesAsStaysOnVMRules(t *testing.T) {
	m, _ := workerModel(t, polBase)
	m.w, m.h = 100, 30
	m.gotoSection(screenAccess, sectionIndex(screenAccess, "VM Rules"))
	press(m, "s")
	if !strings.Contains(m.text.prompt, "or nothing for web.json") {
		t.Errorf("prompt %q", m.text.prompt)
	}
	a := press(m, "\r")
	if a == nil || a.Req.Op != opPolicyWrite || a.Argv[0] != "web.json" {
		t.Fatalf("save: %+v", a)
	}
	next := m.result(dashResult{act: *a, resp: &helperipc.Response{Log: "/home/u/.config/scuro/policies/web.json"}})
	if m.mode != modeView || m.viewSec != viewVMRules || next == nil || next.Req.Op != opPolicyScan || m.polWant == "" {
		t.Fatalf("after the save: mode %v sec %d next %+v want %q", m.mode, m.viewSec, next, m.polWant)
	}
}
