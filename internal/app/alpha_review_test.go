package app

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"scuro/internal/helperipc"
)

func TestAlphaReviewDisconnectKeepsUnrelatedSavedRules(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	web := repairPolicy("web", `{"host_exec":true}`)
	api := repairPolicy("api", `{"listen":[{"port":8080,"from":["web"]}]}`)
	original := repairPolicy("web", `{}`)
	d := &repairDaemon{live: map[string]string{"web": web, "api": api}, saved: map[string]string{"web": original, "api": api}}
	be := d.backend(t)
	plan := PlanRoute(be, RouteEdit{From: "web", To: "api", Port: 8080})
	if plan.Problem != "" || plan.Blocked() {
		return
	} // A separate review is safe.
	ApplyRoutePlan(be, plan, nil)
	if networkOf(t, original) != networkOf(t, d.saved["web"]) {
		t.Fatal("disconnect also persisted unrelated host_exec permission")
	}
}

func TestAlphaReviewProjectDoesNotPassAcrossRevisions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "scuro.json")
	if err := os.WriteFile(path, []byte(`{"version":1,"members":[{"name":"web"},{"name":"api"}],"routes":[],"host_exec":[]}`), 0600); err != nil {
		t.Fatal(err)
	}
	// API allows host commands initially. Enable them on web before
	// disabling them on API. At least one VM always violates the record.
	for _, mode := range []string{"before", "after", "switched"} {
		n := 0
		be := func(req helperipc.Request) (*helperipc.Response, error) {
			n++
			before := mode == "before" || mode == "switched" && n == 1
			var rows []helperipc.VMPolicy
			for _, name := range []string{"web", "api"} {
				if req.Name != "" && name != req.Name {
					continue
				}
				rule := "{}"
				if (name == "api") == before {
					rule = `{"host_exec":true}`
				}
				text := repairPolicy(name, rule)
				rows = append(rows, helperipc.VMPolicy{Name: name, Text: text, Base: networkOf(t, text)})
			}
			return &helperipc.Response{Policies: rows}, nil
		}
		r := ReadProject(path, be)
		if mode != "switched" && r.Status != AccessFail {
			t.Fatalf("unexpected control %s: %s", mode, r.Status)
		}
		if r.ExitCode() == 0 {
			t.Errorf("%s: passed a project that always contains an unlisted grant", mode)
		}
	}
}

// With the daemon's policy generation, reads of two states are read again,
// and a state that changes on every read is Incomplete, never a result.
func TestProjectReadsOneGeneration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "scuro.json")
	if err := os.WriteFile(path, []byte(`{"version":1,"members":[{"name":"web"},{"name":"api"}],"routes":[],"host_exec":[]}`), 0600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name   string
		gen    func(n int) string
		status string
		reason string
	}{
		{"stable", func(int) string { return "g1" }, AccessPass, ""},
		{"changed once", func(n int) string { return map[bool]string{true: "g1", false: "g2"}[n == 1] }, AccessPass, ""},
		{"always changing", func(n int) string { return fmt.Sprint("g", n) }, accessIncomplete, ReasonChanging},
	} {
		t.Run(c.name, func(t *testing.T) {
			n := 0
			be := func(req helperipc.Request) (*helperipc.Response, error) {
				n++
				text := repairPolicy(req.Name, `{}`)
				return &helperipc.Response{PolicyGeneration: c.gen(n), Policies: []helperipc.VMPolicy{{Name: req.Name, Text: text, Base: networkOf(t, text)}}}, nil
			}
			r := ReadProject(path, be)
			if r.Status != c.status || r.Reason != c.reason {
				t.Fatalf("status %s reason %q after %d reads", r.Status, r.Reason, n)
			}
			if c.reason == ReasonChanging && len(r.Checks) != 0 {
				t.Errorf("reported findings from mixed policy states: %v", r.Checks)
			}
		})
	}
}
