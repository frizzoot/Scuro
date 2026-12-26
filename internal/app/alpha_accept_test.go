package app

import (
	"fmt"
	"os"
	"path/filepath"
	"scuro/internal/helperipc"
	"strings"
	"testing"
)

// A always allows API commands. B always allows web commands. A reader
// taking web from A and API from B sees neither permission.
func TestFollowupAcceptRequiresConsistentPolicies(t *testing.T) {
	path := filepath.Join(t.TempDir(), "scuro.json")
	if err := os.WriteFile(path, []byte(`{"version":1,"members":[{"name":"web"},{"name":"api"}],"routes":[],"host_exec":["web","api"]}`), 0600); err != nil {
		t.Fatal(err)
	}
	n := 0
	be := func(req helperipc.Request) (*helperipc.Response, error) {
		n++
		gen := "a"
		if n%2 == 0 {
			gen = "b"
		}
		rule := "{}"
		if (req.Name == "api") == (gen == "a") {
			rule = `{"host_exec":true}`
		}
		return &helperipc.Response{PolicyGeneration: gen, Policies: []helperipc.VMPolicy{{Name: req.Name, Text: repairPolicy(req.Name, rule)}}}, nil
	}
	r := ReadProject(path, be)
	if r.Reason != ReasonChanging {
		t.Fatalf("unstable control: %s %s", r.Status, r.Reason)
	}
	dry, err := AcceptProject(be, path, ProjectRun{DryRun: true})
	if err != nil {
		return
	}
	if len(dry.HostOff) == 2 {
		t.Errorf("preview combines two incompatible policy states: %v", dry.Lines())
	}
	change, err := AcceptProject(be, path, ProjectRun{Base: dry.Base})
	if err == nil && len(change.HostOff) == 2 {
		t.Fatal("saved a record with both permissions off although one was always enabled")
	}
}

// A change made from policies that never settle leaves the project file
// as it was. A confirmation that differs from its preview needs a new
// review. A stable retry saves.
func TestFollowupAcceptSavesOnlyFromOneState(t *testing.T) {
	path := filepath.Join(t.TempDir(), "scuro.json")
	orig := []byte(`{"version":1,"members":[{"name":"web"},{"name":"api"}],"routes":[],"host_exec":["web","api"]}`)
	if err := os.WriteFile(path, orig, 0600); err != nil {
		t.Fatal(err)
	}
	n, stable, apiOn := 0, false, true
	be := func(req helperipc.Request) (*helperipc.Response, error) {
		n++
		gen := map[bool]string{true: "a", false: "b"}[n%2 == 1]
		rule := "{}"
		if stable {
			gen = "s"
			if req.Name == "api" && apiOn {
				rule = `{"host_exec":true}`
			}
		} else if (req.Name == "api") == (gen == "a") {
			rule = `{"host_exec":true}`
		}
		return &helperipc.Response{PolicyGeneration: gen, Policies: []helperipc.VMPolicy{{Name: req.Name, Text: repairPolicy(req.Name, rule)}}}, nil
	}
	if _, err := AcceptProject(be, path, ProjectRun{}); err == nil {
		t.Fatal("accepted policies that changed on every read")
	}
	if got, _ := os.ReadFile(path); string(got) != string(orig) {
		t.Fatalf("project file changed: %s", got)
	}
	stable = true
	dry, err := AcceptProject(be, path, ProjectRun{DryRun: true})
	if err != nil || len(dry.HostOff) != 1 || dry.HostOff[0] != "web" {
		t.Fatalf("stable preview: %v %v", dry.Lines(), err)
	}
	apiOn = false
	if _, err := AcceptProject(be, path, ProjectRun{Base: dry.Base}); err == nil {
		t.Fatal("saved a change that differs from its review")
	}
	if got, _ := os.ReadFile(path); string(got) != string(orig) {
		t.Fatalf("project file changed: %s", got)
	}
	apiOn = true
	if _, err := AcceptProject(be, path, ProjectRun{Base: dry.Base}); err != nil {
		t.Fatalf("stable retry: %v", err)
	}
	r := ReadProject(path, be)
	if r.Status != AccessPass {
		t.Fatalf("after accept: %s %v", r.Status, r.Notes())
	}
}

// A route plan reads both ends from one policy state, for a removal as for
// a connection: reads that keep changing give no plan, and a stable read
// plans as before.
func TestFollowupRoutePlanReadsOneState(t *testing.T) {
	for _, connect := range []bool{true, false} {
		n, stable := 0, false
		be := func(req helperipc.Request) (*helperipc.Response, error) {
			n++
			gen := fmt.Sprint("g", n)
			if stable {
				gen = "s"
			}
			net := `{"routes":[{"to":"api","port":8080}]}`
			if req.Name == "api" {
				net = `{"listen":[{"port":8080,"from":["web"]}]}`
			}
			return &helperipc.Response{PolicyGeneration: gen, Policies: []helperipc.VMPolicy{{Name: req.Name, Text: repairPolicy(req.Name, net)}}}, nil
		}
		e := RouteEdit{From: "web", To: "api", Port: 8080, Connect: connect}
		if p := PlanRoute(be, e); !strings.Contains(p.Problem, "changed during the review") {
			t.Errorf("connect=%t changing: %q", connect, p.Problem)
		}
		stable = true
		if p := PlanRoute(be, e); p.Problem != "" {
			t.Errorf("connect=%t stable: %q", connect, p.Problem)
		}
	}
}
