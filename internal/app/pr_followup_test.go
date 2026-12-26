package app

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"scuro/internal/helperipc"
)

// State A permits only outgoing traffic, state B only incoming.
// The route never works. A project-only retry must not record it as connected.
func TestPRRouteRetryNeedsConsistentEndpoints(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	dir := filepath.Join(home, ".config", "scuro", "projects", "demo")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "scuro.json")
	orig := `{"version":1,"members":[{"name":"web"},{"name":"api"}],"routes":[]}`
	if err := os.WriteFile(path, []byte(orig), 0600); err != nil {
		t.Fatal(err)
	}
	be := func(req helperipc.Request) (*helperipc.Response, error) {
		if req.Op == helperipc.OpApply && req.DryRun {
			return &helperipc.Response{}, nil
		}
		if req.Op != helperipc.OpPolicies {
			t.Fatalf("unexpected operation %s", req.Op)
		}
		gen, net := "a", `{"routes":[{"to":"api","port":8080}]}`
		if req.Name == "api" {
			gen, net = "b", `{"listen":[{"port":8080,"from":["web"]}]}`
		}
		return &helperipc.Response{PolicyGeneration: gen, Policies: []helperipc.VMPolicy{{Name: req.Name, Text: repairPolicy(req.Name, net)}}}, nil
	}
	e := RouteEdit{From: "web", To: "api", Port: 8080, Connect: true}
	pre := PlanRoute(be, e)
	if pre.Problem != "" {
		return
	}
	if len(pre.ProjectsPending()) != 1 {
		t.Fatalf("expected the demo project: %+v", pre)
	}
	confirm := PlanRoute(be, e)
	if confirm.Problem != "" || pre.Digest() != confirm.Digest() || len(confirm.Sides) != 0 {
		return
	}
	steps := ApplyRoutePlan(be, confirm, []string{path})
	result, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(result) != orig {
		t.Fatalf("wrote a route that was never open: %+v, file %s", steps, result)
	}
}

func TestPRUnreadableDiskReview(t *testing.T) {
	r := ReviewRemoval("web", RemovalFacts{VMs: []helperipc.VMInfo{{Name: "web", State: helperipc.StateStopped}}, Disks: []helperipc.DiskInfo{{Name: "web", Unreadable: true}}})
	if !slices.Contains(r.JSON()["unknown"].([]string), "disks") {
		t.Errorf("unverified disk shown as known: %#v", r.JSON())
	}
	for _, row := range r.Rows() {
		if row[0] == "Disk" && strings.HasPrefix(row[1], "Kept") {
			t.Errorf("unverified size: %v", row)
		}
	}
	for _, n := range r.Notes() {
		if strings.Contains(n, "-reuse-disk") {
			t.Errorf("unverified reuse hint: %s", n)
		}
	}
}
