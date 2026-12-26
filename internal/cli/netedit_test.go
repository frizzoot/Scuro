package cli

import (
	"bytes"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"scuro/internal/app"
	"scuro/internal/firewall"
	"scuro/internal/helperipc"
	"scuro/internal/policy"
)

// A route whose destination was removed: the plan changes only the caller,
// names the missing end as unavailable, lists what stays and the project
// that records the route, and applying it removes exactly that rule.
func TestRemoveRouteToARemovedVM(t *testing.T) {
	d := projectDaemon(t)
	projectRun(t, 0, "create", "app")
	for _, n := range []string{"web", "db", "api"} {
		projectRun(t, 0, "add", "app", n)
	}
	projectRun(t, 0, "connect", "app", "@web", "@db", "5432")
	if err := d.Saved.Delete("db"); err != nil {
		t.Fatal(err)
	}
	e := app.RouteEdit{From: "web", To: "db", Port: 5432}
	plan := app.PlanRoute(app.DaemonCall, e)
	if plan.Problem != "" || len(plan.Sides) != 1 || plan.Sides[0].VM != "web" || !plan.Sides[0].Caller ||
		!slices.Equal(plan.Unavailable, []string{"db"}) || len(plan.Projects) != 1 || !plan.Projects[0].Listed {
		t.Fatalf("plan %+v", plan)
	}
	if !slices.Contains(plan.Stays, "web → api:8080 stays") {
		t.Errorf("stays %v", plan.Stays)
	}
	if again := app.PlanRoute(app.DaemonCall, e); again.Digest() != plan.Digest() {
		t.Error("the same state gave another digest")
	}
	steps := app.ApplyRoutePlan(app.DaemonCall, plan, []string{plan.Projects[0].Path})
	if len(steps) != 2 || steps[0].Result != "Completed" || steps[1].Result != "Completed" {
		t.Fatalf("steps %+v", steps)
	}
	n := savedNetwork(t, d, "web")
	if slices.Contains(n.Routes, policy.Route{To: "db", Port: 5432}) || !slices.Contains(n.Routes, policy.Route{To: "api", Port: 8080}) {
		t.Errorf("routes %v", n.Routes)
	}
	root, rec, err := app.OpenProjectFile(plan.Projects[0].Path)
	if err != nil {
		t.Fatal(err)
	}
	root.Close()
	if slices.Contains(rec.Routes, policy.ProjectRoute{From: "web", To: "db", Port: 5432}) || len(rec.Routes) != 2 {
		t.Errorf("project routes %v", rec.Routes)
	}
	// Applied once: a second apply of the old plan is refused by its base.
	if steps := app.ApplyRoutePlan(app.DaemonCall, plan, nil); steps[0].Result != "Failed" {
		t.Errorf("stale plan %+v", steps)
	}
}

// A caller that was removed: only it leaves the listener's port, and the
// other callers stay.
func TestRemoveRemovedCallerKeepsOthers(t *testing.T) {
	d := projectDaemon(t)
	projectRun(t, 0, "create", "app")
	for _, n := range []string{"web", "db", "api"} {
		projectRun(t, 0, "add", "app", n)
	}
	projectRun(t, 0, "connect", "app", "@web", "@db", "5432")
	if err := d.Saved.Delete("web"); err != nil {
		t.Fatal(err)
	}
	plan := app.PlanRoute(app.DaemonCall, app.RouteEdit{From: "web", To: "db", Port: 5432})
	if plan.Problem != "" || len(plan.Sides) != 1 || plan.Sides[0].VM != "db" || plan.Sides[0].Caller ||
		!slices.Contains(plan.Stays, "api → db:5432 stays") {
		t.Fatalf("plan %+v", plan)
	}
	app.ApplyRoutePlan(app.DaemonCall, plan, nil)
	if n := savedNetwork(t, d, "db"); len(n.Listen) != 1 || !slices.Equal(n.Listen[0].From, []string{"api"}) {
		t.Errorf("listen %v", n.Listen)
	}
}

// Connect from Network needs no project; both ends change, and a project
// with both as VM members is offered.
func TestConnectWithoutAProject(t *testing.T) {
	d := projectDaemon(t)
	plan := app.PlanRoute(app.DaemonCall, app.RouteEdit{From: "api", To: "web", Port: 9000, Connect: true})
	if plan.Problem != "" || len(plan.Sides) != 2 || plan.Sides[0].VM != "web" || len(plan.Projects) != 0 {
		t.Fatalf("plan %+v", plan)
	}
	if steps := app.ApplyRoutePlan(app.DaemonCall, plan, nil); steps[0].Result != "Completed" || steps[1].Result != "Completed" {
		t.Fatalf("steps %+v", steps)
	}
	if !slices.Contains(savedNetwork(t, d, "api").Routes, policy.Route{To: "web", Port: 9000}) {
		t.Error("no route")
	}
	if again := app.PlanRoute(app.DaemonCall, app.RouteEdit{From: "api", To: "web", Port: 9000, Connect: true}); !again.Nothing {
		t.Errorf("connected twice: %+v", again)
	}
	if p := app.PlanRoute(app.DaemonCall, app.RouteEdit{From: "api", To: "gone", Port: 1, Connect: true}); !strings.Contains(p.Problem, "not available") {
		t.Errorf("connect to an unavailable VM: %+v", p)
	}
	dir, _ := app.PersonalProjects()
	projectRun(t, 0, "create", "app")
	projectRun(t, 0, "add", "app", "web")
	projectRun(t, 0, "add", "app", "db")
	p := app.PlanRoute(app.DaemonCall, app.RouteEdit{From: "web", To: "db", Port: 5432, Connect: true})
	if len(p.Projects) != 1 || p.Projects[0].Path != filepath.Join(dir, "app", app.ProjectFile) || p.Projects[0].Listed {
		t.Errorf("projects %+v", p.Projects)
	}
}

// Runs only with the package's in-process projectDaemon, saved test VMs
// under t.TempDir and the test user's temporary HOME. No guest is booted.
func TestNetworkReviewDisconnectAfterRemoval(t *testing.T) {
	for _, removed := range []string{"web", "db"} {
		t.Run(removed, func(t *testing.T) {
			d := projectDaemon(t)
			projectRun(t, 0, "create", "app")
			for _, n := range []string{"web", "db", "api"} {
				projectRun(t, 0, "add", "app", n)
			}
			projectRun(t, 0, "connect", "app", "@web", "@db", "5432")
			projectRun(t, 0, "connect", "app", "@web", "@api", "8443")
			var out, errs bytes.Buffer
			if rc := run([]string{"rm", "-dry-run", "@" + removed}, &out, &errs); rc != 0 {
				t.Fatal(out.String(), errs.String())
			}
			t.Logf("removal preview: %s", out.String())
			out.Reset()
			errs.Reset()
			if rc := run([]string{"rm", "-y", "@" + removed}, &out, &errs); rc != 0 {
				t.Fatal(out.String(), errs.String())
			}
			t.Logf("removal result: %s %s", out.String(), errs.String())
			route := policy.Route{To: "db", Port: 5432}
			if removed == "db" {
				if !slices.Contains(savedNetwork(t, d, "web").Routes, route) {
					t.Fatal("expected stale route")
				}
			} else {
				if !slices.Contains(savedNetwork(t, d, "db").Listen[0].From, "web") {
					t.Fatal("expected stale caller")
				}
			}
			result, _ := projectRun(t, 0, "disconnect", "app", "@web", "@db", "5432")
			t.Logf("disconnect: %s", result)
			if removed == "db" {
				n := savedNetwork(t, d, "web")
				if slices.Contains(n.Routes, route) || !slices.Contains(n.Routes, policy.Route{To: "api", Port: 8443}) {
					t.Fatalf("unexpected routes: %v", n.Routes)
				}
			} else {
				n := savedNetwork(t, d, "db")
				if !slices.Equal(n.Listen[0].From, []string{"api"}) {
					t.Fatalf("unexpected listener: %v", n.Listen)
				}
			}
		})
	}
}

func TestNetworkReviewOnlyLocalEvidence(t *testing.T) {
	rows := app.BuildRoutes([]helperipc.VMNet{{Name: "web", Routes: []helperipc.NetRoute{{To: "gone", Port: 5432}}}})
	if len(rows) != 1 || strings.Contains(rows[0].Note, "VM not found") {
		t.Errorf("cannot distinguish missing and not visible: %+v", rows)
	}
}

func TestNetworkReviewIncomingReference(t *testing.T) {
	rows := app.BuildRoutes([]helperipc.VMNet{{Name: "db", Listen: []helperipc.NetListen{{Port: 5432, From: []string{"gone", "host"}}}}})
	if len(rows) != 2 {
		t.Errorf("local listen permission missing from review: %+v", rows)
	}
}

func TestNetworkReviewRangeCoverage(t *testing.T) {
	vm := []helperipc.VMNet{{Name: "web", Internal: []string{"10.1.2.0/24"}}}
	fw := &firewall.Settings{Internal: []string{"10.0.0.0/8"}}
	rows := app.BuildHostRows(vm, fw)
	t.Logf("rows: %+v", rows)
	_, changed := toggle(fw.Internal, "10.1.2.0/24", false)
	if !changed {
		t.Log("an exact removal of the requested prefix changes nothing")
	}
	for _, r := range rows {
		if r.Open && r.VM == "-" {
			t.Errorf("a broader rule covers the request but is reported as unrequested: %+v", r)
		}
	}
}
