package app

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"scuro/internal/helperipc"
	"scuro/internal/policy"
)

// repairDaemon keeps the rules in force and the saved policy of running
// VMs, like the daemon: an apply changes the rules in force, then saves
// them unless saveFails, and the policy list says when the two differ.
type repairDaemon struct {
	live, saved map[string]string
	saveFails   bool
	applies     int
}

func networkOf(t *testing.T, text string) string {
	t.Helper()
	p, err := policy.Parse([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(p.Network)
	return string(b)
}

func (d *repairDaemon) backend(t *testing.T) Backend {
	return func(req helperipc.Request) (*helperipc.Response, error) {
		switch req.Op {
		case helperipc.OpPolicies:
			var out []helperipc.VMPolicy
			for name, text := range d.live {
				if req.Name != "" && req.Name != name {
					continue
				}
				row := helperipc.VMPolicy{Name: name, Running: true, Text: text, Base: "base-" + networkOf(t, text),
					SavedDiffers: networkOf(t, text) != networkOf(t, d.saved[name])}
				if row.SavedDiffers {
					row.SavedText, row.SavedBase = d.saved[name], "saved-"+d.saved[name]
				}
				out = append(out, row)
			}
			return &helperipc.Response{Policies: out}, nil
		case helperipc.OpApply:
			p, err := policy.Parse([]byte(req.Policy))
			if err != nil {
				return nil, err
			}
			if req.ApplyBase != "base-"+networkOf(t, d.live[p.Name]) {
				return &helperipc.Response{Error: "the policy in force changed"}, nil
			}
			keep := req.Policy
			if req.SavedPolicy != "" {
				if req.SavedBase != "saved-"+d.saved[p.Name] {
					return &helperipc.Response{Error: "the saved policy changed"}, nil
				}
				keep = req.SavedPolicy
			}
			if req.DryRun {
				return &helperipc.Response{Apply: &helperipc.ApplyResult{Live: true}}, nil
			}
			d.applies++
			d.live[p.Name] = req.Policy
			if d.saveFails {
				return &helperipc.Response{Apply: &helperipc.ApplyResult{Live: true, SaveFailed: true}}, nil
			}
			d.saved[p.Name] = keep
			return &helperipc.Response{Apply: &helperipc.ApplyResult{Live: true}}, nil
		}
		return nil, errors.New("unexpected " + req.Op)
	}
}

const repairBase = `{"version":1,"name":"NAME","image":{"min_tier":"native"},"resources":{"vcpus":1,"memory_mib":64},"gpu":{"mode":"none"},"network":NET}`

func repairPolicy(name, network string) string {
	return strings.Replace(strings.Replace(repairBase, "NAME", name, 1), "NET", network, 1)
}

// A1: a route removal whose saves failed is in force now, and the next
// plan finds that the saved policies still allow the route: it plans a
// save of the rules in force for each end, instead of "nothing to do".
// After the repair, the saved policies match the rules in force at both
// ends, and the plan after that is empty.
func TestRouteRemovalWithFailedSavesIsRepaired(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	web := repairPolicy("web", `{"routes":[{"to":"api","port":8080}]}`)
	api := repairPolicy("api", `{"listen":[{"port":8080,"from":["web"]}]}`)
	d := &repairDaemon{live: map[string]string{"web": web, "api": api}, saved: map[string]string{"web": web, "api": api}, saveFails: true}
	be := d.backend(t)
	e := RouteEdit{From: "web", To: "api", Port: 8080}

	plan := PlanRoute(be, e)
	if plan.Problem != "" || len(plan.Sides) != 2 {
		t.Fatalf("first plan %+v", plan)
	}
	for _, s := range ApplyRoutePlan(be, plan, nil) {
		if s.Result != "Partial" {
			t.Fatalf("step %+v", s)
		}
	}
	// Both ends run without the route; both saved policies still have it.
	if strings.Contains(d.live["web"], "api") || !strings.Contains(d.saved["web"], "api") {
		t.Fatalf("live %s saved %s", d.live["web"], d.saved["web"])
	}

	plan = PlanRoute(be, e)
	if plan.Nothing || len(plan.Sides) != 2 || !plan.Sides[0].Repair || !plan.Sides[1].Repair {
		t.Fatalf("the retry plan does not repair the saved policies: %+v", plan)
	}
	// A save that fails again stays Partial and is offered again.
	if steps := ApplyRoutePlan(be, plan, nil); steps[0].Result != "Partial" {
		t.Fatalf("steps %+v", steps)
	}
	d.saveFails = false
	for _, s := range ApplyRoutePlan(be, PlanRoute(be, e), nil) {
		if s.Result != "Completed" || !strings.HasPrefix(s.What, "Save the change for") {
			t.Fatalf("repair step %+v", s)
		}
	}
	for _, name := range []string{"web", "api"} {
		if networkOf(t, d.live[name]) != networkOf(t, d.saved[name]) {
			t.Errorf("%s: saved %s, in force %s", name, d.saved[name], d.live[name])
		}
	}
	if plan := PlanRoute(be, e); !plan.Nothing || len(plan.Sides) != 0 {
		t.Fatalf("plan after the repair %+v", plan)
	}
}

// A1: a Partial side skips the project records, so they keep saying what
// the saved policies say until the change is finished.
func TestRoutePartialSkipsProjectRecords(t *testing.T) {
	web := repairPolicy("web", `{"routes":[{"to":"api","port":8080}]}`)
	d := &repairDaemon{live: map[string]string{"web": web}, saved: map[string]string{"web": web}, saveFails: true}
	be := d.backend(t)
	plan := PlanRoute(be, RouteEdit{From: "web", To: "api", Port: 8080})
	steps := ApplyRoutePlan(be, plan, []string{"/nonexistent/project/scuro.json"})
	if len(steps) != 2 || steps[0].Result != "Partial" || steps[1].Result != "Skipped" || steps[1].Why == "" {
		t.Fatalf("steps %+v", steps)
	}
}

// A1 follow-up: a repair changes only the rule asked for in the saved
// policy. Here a route removal was in force but not saved, and the rules in
// force also differ in an unrelated way (host_exec). Removing the route
// again takes it out of the saved policy and leaves host_exec off there, in
// a route change and in a project disconnect alike.
func TestRepairChangesOnlyTheAskedRule(t *testing.T) {
	webLive := repairPolicy("web", `{"host_exec":true}`)
	webSaved := repairPolicy("web", `{"routes":[{"to":"api","port":8080}]}`)
	api := repairPolicy("api", `{"listen":[{"port":8080,"from":["web"]}]}`)
	apiLive := repairPolicy("api", `{}`)
	check := func(t *testing.T, d *repairDaemon) {
		t.Helper()
		if want := networkOf(t, repairPolicy("web", `{}`)); networkOf(t, d.saved["web"]) != want {
			t.Errorf("web saved %s, want %s", d.saved["web"], want)
		}
		if want := networkOf(t, apiLive); networkOf(t, d.saved["api"]) != want {
			t.Errorf("api saved %s, want %s", d.saved["api"], want)
		}
		if networkOf(t, d.live["web"]) != networkOf(t, webLive) {
			t.Errorf("web in force changed: %s", d.live["web"])
		}
	}
	t.Run("route", func(t *testing.T) {
		t.Setenv("HOME", t.TempDir())
		t.Setenv("XDG_CONFIG_HOME", t.TempDir())
		d := &repairDaemon{live: map[string]string{"web": webLive, "api": apiLive}, saved: map[string]string{"web": webSaved, "api": api}}
		be := d.backend(t)
		plan := PlanRoute(be, RouteEdit{From: "web", To: "api", Port: 8080})
		if plan.Problem != "" || len(plan.Sides) != 2 || !plan.Sides[0].Repair {
			t.Fatalf("plan %+v", plan)
		}
		for _, s := range ApplyRoutePlan(be, plan, nil) {
			if s.Result != "Completed" {
				t.Fatalf("step %+v", s)
			}
		}
		check(t, d)
		if plan := PlanRoute(be, RouteEdit{From: "web", To: "api", Port: 8080}); !plan.Nothing {
			t.Fatalf("plan after the repair %+v", plan)
		}
	})
	t.Run("project", func(t *testing.T) {
		t.Setenv("HOME", t.TempDir())
		t.Setenv("XDG_CONFIG_HOME", t.TempDir())
		dir := t.TempDir()
		record := `{"version":1,"members":[{"name":"web"},{"name":"api"}],"routes":[{"from":"web","to":"api","port":8080}]}`
		if err := os.WriteFile(filepath.Join(dir, "scuro.json"), []byte(record), 0o600); err != nil {
			t.Fatal(err)
		}
		d := &repairDaemon{live: map[string]string{"web": webLive, "api": apiLive}, saved: map[string]string{"web": webSaved, "api": api}}
		if _, err := ConnectMembers(d.backend(t), dir, "web", "api", 8080, false, ProjectRun{}); err != nil {
			t.Fatal(err)
		}
		check(t, d)
	})
}

// A1 follow-up: when both policy changes went through but the project
// update failed, the next plan updates the record alone: no policy write,
// and the record written once.
func TestRouteRetriesOnlyTheProjectRecord(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	dir := filepath.Join(home, ".config", "scuro", "projects", "shop")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	record := `{"version":1,"members":[{"name":"web"},{"name":"api"}],"routes":[{"from":"web","to":"api","port":8080}]}`
	if err := os.WriteFile(filepath.Join(dir, "scuro.json"), []byte(record), 0o600); err != nil {
		t.Fatal(err)
	}
	web := repairPolicy("web", `{}`)
	api := repairPolicy("api", `{}`)
	d := &repairDaemon{live: map[string]string{"web": web, "api": api}, saved: map[string]string{"web": web, "api": api}}
	be := d.backend(t)
	plan := PlanRoute(be, RouteEdit{From: "web", To: "api", Port: 8080})
	pending := plan.ProjectsPending()
	if plan.Problem != "" || plan.Nothing || len(plan.Sides) != 0 || len(pending) != 1 {
		t.Fatalf("plan %+v", plan)
	}
	steps := ApplyRoutePlan(be, plan, []string{pending[0].Path})
	if len(steps) != 1 || steps[0].Result != "Completed" || d.applies != 0 {
		t.Fatalf("steps %+v, %d policy writes", steps, d.applies)
	}
	if plan := PlanRoute(be, RouteEdit{From: "web", To: "api", Port: 8080}); !plan.Nothing {
		t.Fatalf("plan after the update %+v", plan)
	}
}
