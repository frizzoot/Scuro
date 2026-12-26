package dashboard

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"scuro/internal/app"
	"scuro/internal/helperipc"
)

// x on a route to a VM this account cannot see: the review names the one
// VM that changes, the unavailable end as unchanged, the project entry and
// the rules that stay, with Back first; the choice sends exactly the plan
// read, and the projects of the VM are checked again.
func TestRouteRemoveReview(t *testing.T) {
	m := netModel()
	m.w, m.h = 120, 40
	m.homeIndex = []app.ProjectResult{{Name: "app", Path: "/p/app/scuro.json", Members: []app.MemberState{{Kind: "vm", Name: "web"}}}}
	for i, r := range m.routeRows() {
		if r.From == "web" && r.To == "ghost" {
			m.netSel[secRoutes] = i
		}
	}
	a := press(m, "x")
	if a == nil || a.Req.Op != opRoutePlan || strings.Join(a.Argv, " ") != "web ghost 1 remove" {
		t.Fatalf("x: %+v", a)
	}
	plan := &app.RoutePlan{
		Edit:        app.RouteEdit{From: "web", To: "ghost", Port: 1},
		Sides:       []app.RouteSide{{VM: "web", Caller: true, What: "Remove the outgoing rule to ghost:1", Running: true, Changes: []string{"- route ghost:1"}}},
		Unavailable: []string{"ghost"},
		Stays:       []string{"web → api:8000 stays"},
		Projects:    []app.RouteProject{{Name: "app", Path: "/p/app/scuro.json", Listed: true}},
	}
	m.result(dashResult{act: *a, resp: &helperipc.Response{}, route: plan})
	info := strings.Join(m.menu.info, "\n")
	for _, want := range []string{"web: Remove the outgoing rule to ghost:1", "ghost: Unavailable. No change to this VM",
		"Project app: Remove the matching project entry", "Other rules: web → api:8000 stays", "Policy files: No changes"} {
		if !strings.Contains(info, want) {
			t.Errorf("review lacks %q:\n%s", want, info)
		}
	}
	if m.mode != modeMenu || m.menu.items[0].label != "Back" || m.menu.items[1].label != "Remove Rule" || !m.menu.items[1].danger || m.menu.items[2].label != "Remove Rule Only" {
		t.Fatalf("items %+v", m.menu.items)
	}
	plainRender(m)
	apply := press(m, "\x1b[B\r")
	if apply == nil || apply.Req.Op != opRouteApply || apply.Argv[4] != plan.Digest() {
		t.Fatalf("apply: %+v %q mode %v sel %d", apply, m.status, m.mode, m.menu.sel)
	}
	// The projects updated, then those to check again after an empty mark.
	if got := strings.Join(apply.Argv[5:], " "); got != "/p/app/scuro.json  /p/app/scuro.json" {
		t.Fatalf("projects %q", got)
	}
	// A step that did not complete is named; nothing is retried.
	next := m.result(dashResult{act: *apply, resp: &helperipc.Response{}, steps: []recStep{{name: "web", result: resCompleted}, {name: "app", result: "Failed", why: "the file changed"}}})
	if next == nil || next.Req.Op != helperipc.OpNetwork || !m.statusE || !strings.Contains(m.status, "Partial: app: Failed (the file changed)") {
		t.Fatalf("partial: %+v %q", next, m.status)
	}
}

// A change a running VM cannot take names the VM and writes nothing.
func TestRouteReviewBlocked(t *testing.T) {
	m := netModel()
	plan := &app.RoutePlan{Edit: app.RouteEdit{From: "web", To: "db", Port: 5432, Connect: true},
		Sides: []app.RouteSide{{VM: "db", What: "Let web connect on port 5432", Running: true, Blocker: "the listen rules are fixed while it runs"}}}
	m.result(dashResult{act: app.DashAction{Req: helperipc.Request{Op: opRoutePlan}, Local: true}, resp: &helperipc.Response{}, route: plan})
	if m.mode != modeMenu || len(m.menu.items) != 2 || m.menu.items[1].label != "Open db" {
		t.Fatalf("blocked: %+v", m.menu.items)
	}
	if !strings.Contains(strings.Join(m.menu.info, " "), "Stop it first") {
		t.Errorf("info %q", m.menu.info)
	}
}

// f shows the routes that need review; an empty view says how to see others.
func TestRouteFilter(t *testing.T) {
	m := netModel()
	press(m, "f")
	if m.mode != modeMenu || m.menu.title != "Show Which Routes?" {
		t.Fatalf("f: %v %q", m.mode, m.menu.title)
	}
	press(m, "\x1b[B\r")
	if m.routeShow != routeReview {
		t.Fatalf("show %d", m.routeShow)
	}
	for _, r := range m.routeRows() {
		if r.Status != app.StatusBlocked && r.Status != app.StatusUnavailable {
			t.Errorf("needs review shows %+v", r)
		}
	}
	m.routeShow = routeRemote
	if out := plainRender(m); !strings.Contains(out, "No routes to show (Remote). Press f to show others") {
		t.Errorf("empty view:\n%s", out)
	}
}

// unavailableReport is a report with one rule to a VM this account cannot
// see (web → old-db) and one listen rule for such a caller (old-job → db).
func unavailableReport() *app.ReportData {
	return &app.ReportData{Net: []helperipc.VMNet{
		{Name: "web", Running: true, Routes: []helperipc.NetRoute{{To: "old-db", Port: 5432}}},
		{Name: "db", Listen: []helperipc.NetListen{{Port: 5432, From: []string{"old-job"}}}},
		{Name: "api", Running: true, Routes: []helperipc.NetRoute{{To: "gone", Port: 80}}},
	}}
}

func routeFindings(fs []finding) map[string]finding {
	out := map[string]finding{}
	for _, f := range fs {
		if f.Kind == "Route" {
			out[f.Key] = f
		}
	}
	return out
}

// An unavailable route's item names the VM whose policy still holds the
// rule, belongs to the projects of either end only, and its Activity record
// is filed under those projects.
func TestRouteFindingNamesHolderAndProject(t *testing.T) {
	fs := routeFindings(deriveFindings(unavailableReport(), nil))
	if got := fs["web>old-db:5432"].Problem; got != "Destination unavailable. The policy of web still names old-db" {
		t.Errorf("destination: %q", got)
	}
	if got := fs["old-job>db:5432"].Problem; got != "Caller unavailable. The policy of db still lets old-job in" {
		t.Errorf("caller: %q", got)
	}
	proj := app.ProjectResult{Name: "app", Path: "/p/app/scuro.json", Members: []app.MemberState{{Kind: "vm", Name: "web"}, {Kind: "vm", Name: "db"}}}
	r := unavailableReport()
	for key, want := range map[string]bool{"web>old-db:5432": true, "old-job>db:5432": true, "api>gone:80": false} {
		if got := itemInProject(proj, fs[key].AttnItem, r); got != want {
			t.Errorf("%s in app: %v, want %v", key, got, want)
		}
	}
	m := testModel()
	m.rep, m.homeIndex = r, []app.ProjectResult{proj}
	rec := m.findingRecord(fs["web>old-db:5432"], resObserved, "x")
	if rec.hostWide || !slices.Equal(rec.projects, []string{proj.Path}) {
		t.Errorf("record: hostWide %v projects %v", rec.hostWide, rec.projects)
	}
	if rec := m.findingRecord(fs["api>gone:80"], resObserved, "x"); rec.hostWide || len(rec.projects) != 0 {
		t.Errorf("api's record: hostWide %v projects %v", rec.hostWide, rec.projects)
	}
	// The selected item says what the unavailable end may be.
	if got := m.findingPreview(fs["web>old-db:5432"])[0]; !strings.Contains(got, "old-db was removed, is managed by another account") {
		t.Errorf("preview %q", got)
	}
}

// A route item stays Unchecked while the network rules cannot be read,
// clears only when a read shows the route available, and is no longer
// checked when its rule is gone.
func TestRouteFindingCheck(t *testing.T) {
	prev := deriveFindings(unavailableReport(), nil)
	f := routeFindings(prev)["web>old-db:5432"]

	unread := &app.ReportData{Unread: map[string]string{"Routes": "the daemon did not answer"}}
	if got := routeFindings(deriveFindings(unread, prev))["web>old-db:5432"]; got.unchecked != "the daemon did not answer" {
		t.Errorf("unread: %+v", got)
	}
	back := unavailableReport()
	back.Net = append(back.Net, helperipc.VMNet{Name: "old-db", Listen: []helperipc.NetListen{{Port: 5432, From: []string{"web"}}}})
	if v, _ := checkVerdict(back, f); v != verdictPasses {
		t.Errorf("destination back: verdict %d", v)
	}
	removed := unavailableReport()
	removed.Net[0].Routes = nil
	if v, why := checkVerdict(removed, f); v != verdictGone || why != "Not listed" {
		t.Errorf("rule removed: %d %q", v, why)
	}
	if v, _ := checkVerdict(unavailableReport(), f); v != verdictFails {
		t.Errorf("still there: verdict %d", v)
	}
}

// A route plan only reads: what it says is a message in Activity, never an
// action with an outcome.
func TestRoutePlanIsNoAction(t *testing.T) {
	m := netModel()
	plan := &app.RoutePlan{Edit: app.RouteEdit{From: "web", To: "db", Port: 5432, Connect: true}, Nothing: true}
	m.result(dashResult{act: app.DashAction{Req: helperipc.Request{Op: opRoutePlan}, Local: true}, resp: &helperipc.Response{}, route: plan})
	last := m.msgs[len(m.msgs)-1]
	if last.kind != recMessage || !strings.Contains(last.text, "already let web reach db") {
		t.Errorf("record %+v", last)
	}
}

// A route change is recorded in the projects of both ends.
func TestRouteApplyRecordedForBothEnds(t *testing.T) {
	m := netModel()
	m.homeIndex = []app.ProjectResult{
		{Name: "front", Path: "/p/front/scuro.json", Members: []app.MemberState{{Kind: "vm", Name: "web"}}},
		{Name: "back", Path: "/p/back/scuro.json", Members: []app.MemberState{{Kind: "vm", Name: "db"}}},
	}
	act := app.DashAction{Req: helperipc.Request{Op: opRouteApply, Name: "db"}, Local: true, Done: "Connected web → db:5432",
		Argv: []string{"web", "db", "5432", "connect", "digest", ""}}
	m.result(dashResult{act: act, resp: &helperipc.Response{}, steps: []recStep{{name: "db", result: resCompleted}, {name: "web", result: resCompleted}}})
	var rec *message
	for i := range m.msgs {
		if m.msgs[i].kind == recAction {
			rec = &m.msgs[i]
		}
	}
	if rec == nil || !slices.Contains(rec.projects, "/p/front/scuro.json") || !slices.Contains(rec.projects, "/p/back/scuro.json") {
		t.Fatalf("record %+v", rec)
	}
}

// A plan read again with another digest writes nothing.
func TestRouteApplyRefusesChangedPlan(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	web := strings.Replace(polBase, `"network":{`, `"network":{"routes":[{"to":"ghost","port":1}],`, 1)
	writes := 0
	be := func(req helperipc.Request) (*helperipc.Response, error) {
		switch req.Op {
		case helperipc.OpPolicies:
			return &helperipc.Response{Policies: []helperipc.VMPolicy{{Name: "web", Text: web, Base: "b1"}}}, nil
		case helperipc.OpApply:
			if !req.DryRun {
				writes++
			}
			return &helperipc.Response{Apply: &helperipc.ApplyResult{Changes: []string{"- route ghost:1"}}}, nil
		}
		return nil, errors.New("unexpected " + req.Op)
	}
	e := app.RouteEdit{From: "web", To: "ghost", Port: 1}
	plan := app.PlanRoute(be, e)
	if plan.Problem != "" || len(plan.Sides) != 1 {
		t.Fatalf("plan %+v", plan)
	}
	argv := append(routeEditArgv(e), "not-"+plan.Digest(), "")
	r := runRouteApply(be, app.DashAction{Req: helperipc.Request{Op: opRouteApply, Name: "web"}, Argv: argv})
	if !errors.Is(r.err, app.ErrRouteChanged) || writes != 0 || len(r.steps) != 0 {
		t.Fatalf("stale digest: err %v writes %d steps %+v", r.err, writes, r.steps)
	}
}

// A filtered Routes list says so above the rows and in its count.
func TestRoutesFilterShown(t *testing.T) {
	m := netModel()
	m.w, m.h = 120, 30
	all := len(m.allRoutes())
	m.routeShow = routeReview
	out := plainRender(m)
	n := len(m.routeRows())
	if n == 0 || n == all {
		t.Fatalf("test data: %d of %d", n, all)
	}
	if !strings.Contains(out, "Showing Needs Review") || !strings.Contains(m.netSectionCount(), "of") {
		t.Errorf("count %q\n%s", m.netSectionCount(), out)
	}
}

// A1 follow-up: a route whose policy changes are done but whose project
// record was not updated is offered as a records-only update, which needs
// no side and no route row.
func TestRouteReviewUpdatesOnlyTheRecords(t *testing.T) {
	m := netModel()
	m.w, m.h = 120, 40
	a := app.DashAction{Req: helperipc.Request{Op: opRoutePlan}, Local: true, Argv: []string{"web", "gone", "9", "remove"}}
	plan := &app.RoutePlan{Edit: app.RouteEdit{From: "web", To: "gone", Port: 9},
		Projects: []app.RouteProject{{Name: "app", Path: "/p/app/scuro.json", Listed: true}}}
	m.result(dashResult{act: a, resp: &helperipc.Response{}, route: plan})
	if m.mode != modeMenu || m.menu.title != "Update Projects?" || len(m.menu.items) != 2 || m.menu.items[1].label != "Update Projects" {
		t.Fatalf("menu %q %+v", m.menu.title, m.menu.items)
	}
	if info := strings.Join(m.menu.info, "\n"); !strings.Contains(info, "VM policies: No changes") {
		t.Errorf("info:\n%s", info)
	}
	plainRender(m)
	apply := press(m, "\x1b[B\r")
	if apply == nil || apply.Req.Op != opRouteApply || apply.Req.Name != "web" || apply.Argv[4] != plan.Digest() || apply.Argv[5] != "/p/app/scuro.json" {
		t.Fatalf("apply: %+v %q", apply, m.status)
	}
	m.result(dashResult{act: *apply, resp: &helperipc.Response{}, steps: []recStep{{name: "Update project app", result: "Failed", why: "the file is locked"}}})
	if !strings.Contains(m.status, "could not update the project record") {
		t.Errorf("failed record: %q", m.status)
	}
	// The retry needs no route row: it reads this route's plan again.
	if m.mode != modeMenu || len(m.menu.items) != 2 || m.menu.items[1].label != "Retry Project Update" {
		t.Fatalf("retry menu %q %+v", m.menu.title, m.menu.items)
	}
	if info := strings.Join(m.menu.info, "\n"); !strings.Contains(info, "press A") {
		t.Errorf("retry info:\n%s", info)
	}
	plainRender(m)
	retry := press(m, "\x1b[B\r")
	if retry == nil || retry.Req.Op != opRoutePlan || strings.Join(retry.Argv, " ") != "web gone 9 remove" {
		t.Fatalf("retry: %+v %q", retry, m.status)
	}
}
