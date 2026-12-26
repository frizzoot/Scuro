package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"scuro/internal/app"
	"scuro/internal/helperipc"
	"scuro/internal/policy"
)

type projectChangeJSON struct {
	Version  int `json:"schema_version"`
	Action   string
	Project  string
	Old      string `json:"old_project"`
	Path     string
	Member   string
	DryRun   bool `json:"dry_run"`
	Changed  bool
	Base     *string
	Added    []policy.ProjectRoute
	Removed  []policy.ProjectRoute
	HostOn   []string `json:"host_exec_on"`
	HostOff  []string `json:"host_exec_off"`
	Policies []struct {
		Member       string
		File         *string
		When         string
		Changes      []string
		SavedChanges []string `json:"saved_changes"`
	}
	Blocked []app.RouteCheck
	Stays   *struct {
		Both     []policy.ProjectRoute `json:"both_policies"`
		HostExec bool                  `json:"host_exec"`
		Unknown  []string
	}
	Check     string `json:"project_check"`
	Outcome   string
	Completed []string
	Failed    string `json:"failed_step"`
}

func projectJSON(t *testing.T, code int, args ...string) projectChangeJSON {
	t.Helper()
	out, _ := projectRun(t, code, append(args, "-json")...)
	var got projectChangeJSON
	if err := json.Unmarshal([]byte(out), &got); err != nil || got.Version != 1 {
		t.Fatalf("%v: %v\n%s", args, err, out)
	}
	if strings.Contains(out, "null") && !strings.Contains(out, `"file": null`) {
		t.Fatalf("%v: a list is null\n%s", args, out)
	}
	return got
}

// Each project change has a preview that saves nothing, and a base that
// binds the change to that preview.
func TestProjectChangesAsReviewed(t *testing.T) {
	d := projectDaemon(t)
	dir, _ := app.PersonalProjects()
	file := filepath.Join(dir, "app", app.ProjectFile)
	route := func(from, to string, port int) policy.ProjectRoute {
		return policy.ProjectRoute{From: from, To: to, Port: port}
	}

	if got := projectJSON(t, 0, "create", "first"); got.Action != "project create" || got.Project != "first" || got.Path != filepath.Join(dir, "first", app.ProjectFile) {
		t.Fatalf("%+v", got)
	}
	if got := projectJSON(t, 0, "rename", "first", "app"); got.Action != "project rename" || got.Old != "first" || got.Project != "app" || got.Path != file {
		t.Fatalf("%+v", got)
	}

	// review runs a preview, checks that it saved nothing, and then runs the
	// change with its base.
	review := func(args ...string) (projectChangeJSON, projectChangeJSON) {
		t.Helper()
		before, web, db := readProjectFile(t, file), savedNetwork(t, d, "web"), savedNetwork(t, d, "db")
		dry := projectJSON(t, 0, append(args, "-dry-run")...)
		if !dry.DryRun || dry.Base == nil || !validReviewBase(*dry.Base) || dry.Check != "" {
			t.Fatalf("preview %+v", dry)
		}
		if again := projectJSON(t, 0, append(args, "-dry-run")...); *again.Base != *dry.Base {
			t.Fatalf("%v: the base is not stable", args)
		}
		if readProjectFile(t, file) != before || !reflect.DeepEqual(savedNetwork(t, d, "web"), web) || !reflect.DeepEqual(savedNetwork(t, d, "db"), db) {
			t.Fatalf("%v: the preview changed something", args)
		}
		// Any difference in the project file needs a new review.
		writeProjectFile(t, file, before+"\n")
		if out, errs := projectRun(t, 1, append(args, "-base", *dry.Base, "-json")...); out != "" || !strings.Contains(errs, "changed after the review. Nothing was changed") {
			t.Fatalf("%v: %q %q", args, out, errs)
		}
		if readProjectFile(t, file) != before+"\n" {
			t.Fatalf("%v: a refused change was saved", args)
		}
		writeProjectFile(t, file, before)
		done := projectJSON(t, 0, append(args, "-base", *dry.Base)...)
		if done.DryRun || done.Base != nil || done.Outcome != "" {
			t.Fatalf("change %+v", done)
		}
		if !slices.Equal(done.Added, dry.Added) || !slices.Equal(done.Removed, dry.Removed) || !reflect.DeepEqual(done.Policies, dry.Policies) {
			t.Fatalf("%v: the change is not the preview\n%+v\n%+v", args, dry, done)
		}
		return dry, done
	}

	for _, vm := range []string{"web", "api", "db"} {
		dry, done := review("add", "app", vm)
		if dry.Action != "project add" || dry.Member != vm || !dry.Changed || done.Check != "Pass" {
			t.Fatalf("%+v\n%+v", dry, done)
		}
	}
	dry, done := review("connect", "app", "web", "db", "5432")
	if !slices.Equal(dry.Added, []policy.ProjectRoute{route("web", "db", 5432)}) || len(dry.Policies) != 2 || done.Check != "Pass" {
		t.Fatalf("%+v", dry)
	}
	for i, vm := range []string{"db", "web"} { // the listener opens first
		p := dry.Policies[i]
		if p.Member != vm || p.File != nil || p.When != app.WhenNextStart || len(p.Changes) != 1 || !strings.HasPrefix(p.Changes[0], "+ ") || p.SavedChanges == nil {
			t.Fatalf("%+v", p)
		}
	}
	if n := savedNetwork(t, d, "web"); !slices.Contains(n.Routes, policy.Route{To: "db", Port: 5432}) {
		t.Fatal(n.Routes)
	}
	if got := projectJSON(t, 0, "connect", "app", "web", "db", "5432"); got.Changed || len(got.Policies) != 0 {
		t.Fatalf("%+v", got)
	}
	out, _ := projectRun(t, 0, "disconnect", "-dry-run", "app", "web", "db", "5432")
	if !strings.Contains(out, "OK: Found 3 changes for app. Nothing was saved") || !strings.Contains(out, "Removed  web to db on port 5432") || !strings.Contains(out, "Policy   web, at the next start: - ") {
		t.Fatal(out)
	}
	if dry, _ = review("disconnect", "app", "web", "db", "5432"); len(dry.Removed) != 1 || dry.Policies[0].Member != "web" {
		t.Fatalf("%+v", dry)
	}

	// A member's policy that changes after the review is not the one reviewed.
	dry = projectJSON(t, 0, "connect", "-dry-run", "app", "web", "db", "5432")
	pol := filepath.Join(t.TempDir(), "db.json")
	writeProjectFile(t, pol, readProjectFile(t, accessFile(t, "db-host")))
	if rc := run([]string{"policy", "apply", "-y", "db", pol}, io.Discard, io.Discard); rc != 0 {
		t.Fatal(rc)
	}
	if _, errs := projectRun(t, 1, "connect", "-base", *dry.Base, "app", "web", "db", "5432"); !strings.Contains(errs, "changed after the review") {
		t.Fatal(errs)
	}

	if dry, done = review("accept", "app"); !slices.Equal(dry.HostOn, []string{"db"}) || done.Check != "Pass" || dry.Member != "" {
		t.Fatalf("%+v", dry)
	}
	dry, done = review("remove", "-y", "app", "db")
	if dry.Member != "db" || dry.Stays == nil || !dry.Stays.HostExec || !slices.Equal(dry.Stays.Both, []policy.ProjectRoute{route("api", "db", 5432)}) || done.Stays == nil {
		t.Fatalf("%+v", dry)
	}

	// The deletion has the same check.
	out, _ = projectRun(t, 0, "delete", "-dry-run", "-json", "app")
	var del struct{ Base string }
	if err := json.Unmarshal([]byte(out), &del); err != nil || !validReviewBase(del.Base) {
		t.Fatalf("%v %s", err, out)
	}
	before := readProjectFile(t, file)
	writeProjectFile(t, file, before+"\n")
	if _, errs := projectRun(t, 1, "delete", "-y", "-json", "-base", del.Base, "app"); !strings.Contains(errs, "Nothing was deleted") {
		t.Fatal(errs)
	}
	writeProjectFile(t, file, before)
	if out, _ := projectRun(t, 0, "delete", "-y", "-json", "-base", del.Base, "app"); strings.Contains(out, `"base"`) {
		t.Fatal(out)
	}
}

func TestProjectChangeUsage(t *testing.T) {
	projectDaemon(t)
	projectRun(t, 0, "create", "app")
	projectRun(t, 0, "add", "app", "web")
	base := strings.Repeat("0", 64)
	for _, args := range [][]string{
		{"add", "-base", "", "app", "api"}, {"add", "-base", "x", "app", "api"}, {"add", "-dry-run", "-base", base, "app", "api"},
		{"accept", "-base", "", "app"}, {"connect", "-base", "", "app", "web", "api", "1"}, {"delete", "-y", "-base", "", "app"},
		{"remove", "-y", "-base", "", "app", "web"}, {"remove", "-json", "app", "web"}, {"add", "-json", "app"}, {"create", "-json"},
	} {
		if out, _ := projectRun(t, 2, args...); out != "" {
			t.Errorf("%v wrote %q", args, out)
		}
	}
	if r := checkJSON(t, 0, "app"); len(r.Members) != 1 {
		t.Fatalf("%+v", r)
	}
}

// Scuro is asked about every policy before the first one is saved. A change
// that still stops halfway says what was done.
func TestProjectConnectRefusedAndPartial(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	projectRun(t, 0, "create", "app")
	dir, _ := app.PersonalProjects()
	file := filepath.Join(dir, "app", app.ProjectFile)
	writeProjectFile(t, file, `{"version":1,"members":[{"name":"web"},{"name":"db"}],"routes":[],"host_exec":[]}`)
	pols := map[string]string{"web": emptyNet("web"), "db": emptyNet("db")}
	var refuseDry, refuse, lost string
	applied := 0
	be := func(req helperipc.Request) (*helperipc.Response, error) {
		switch req.Op {
		case helperipc.OpPolicies:
			return &helperipc.Response{Policies: []helperipc.VMPolicy{{Name: req.Name, Running: true, Text: pols[req.Name], Base: "base-" + req.Name}}}, nil
		case helperipc.OpList:
			return &helperipc.Response{VMs: []helperipc.VMInfo{{Name: "web"}, {Name: "db"}}}, nil
		case helperipc.OpApply:
			switch {
			case req.DryRun && req.Name == refuseDry:
				return &helperipc.Response{Error: "network.local_ports is fixed when a VM starts", Apply: &helperipc.ApplyResult{RequiresStop: true}}, nil
			case !req.DryRun && req.Name == refuse:
				return &helperipc.Response{Error: "a stop is in progress"}, nil
			case !req.DryRun && req.Name == lost:
				return nil, errors.New("connection reset")
			case !req.DryRun:
				applied++
			}
			return &helperipc.Response{Apply: &helperipc.ApplyResult{Live: true, Changes: []string{"+ rule of " + req.Name}}}, nil
		}
		return nil, fmt.Errorf("unexpected operation %s", req.Op)
	}
	before := snapshot(t, file)
	connect := func(code int) (projectChangeJSON, string) {
		t.Helper()
		var out, errs strings.Builder
		if rc := projectManage(be, []string{"connect", "-json", "app", "web", "db", "5432"}, &out, &errs); rc != code {
			t.Fatalf("%d %s %s", rc, &out, &errs)
		}
		var got projectChangeJSON
		if out.Len() > 0 {
			if err := json.Unmarshal([]byte(out.String()), &got); err != nil {
				t.Fatal(err, out.String())
			}
		}
		return got, errs.String()
	}

	// web is second in order, and its refusal comes before db changes.
	refuseDry = "web"
	if got, errs := connect(1); applied != 0 || got.Action != "" || !strings.Contains(errs, "local_ports is fixed when a VM starts. Nothing was changed") {
		t.Fatalf("%d applied, %+v, %s", applied, got, errs)
	}
	refuseDry, refuse = "", "db"
	if got, errs := connect(1); applied != 0 || got.Action != "" || !strings.Contains(errs, "A stop is in progress") {
		t.Fatalf("%d applied, %+v, %s", applied, got, errs)
	}
	refuse = "web"
	got, errs := connect(1)
	if applied != 1 || got.Outcome != "partial" || !slices.Equal(got.Completed, []string{"policy:db"}) || got.Failed != "policy:web" || got.Check != "" ||
		!strings.Contains(errs, "The policy of db was already changed") {
		t.Fatalf("%d applied, %+v, %s", applied, got, errs)
	}
	refuse, lost = "", "db"
	if got, _ = connect(1); got.Outcome != "unknown" || len(got.Completed) != 0 || got.Failed != "policy:db" {
		t.Fatalf("%+v", got)
	}
	sameFiles(t, before)
	lost = ""
	if got, _ = connect(0); got.Outcome != "" || got.Policies[0].When != app.WhenNow || !slices.Equal(got.Policies[0].Changes, []string{"+ rule of db"}) {
		t.Fatalf("%+v", got)
	}
}

// The preview of a project of policy files names the rules too.
func TestProjectConnectFilesPreview(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Chdir(t.TempDir())
	writeProjectFile(t, "web.json", emptyNet("web"))
	writeProjectFile(t, "db.json", emptyNet("db"))
	projectRun(t, 0, "init", "web.json", "db.json")
	before := snapshot(t, "web.json", "db.json", app.ProjectFile)
	got := projectJSON(t, 0, "connect", "-dry-run", ".", "web", "db", "5432")
	if len(got.Policies) != 2 || got.Policies[0].File == nil || *got.Policies[0].File != "db.json" || got.Policies[0].When != app.WhenFile || len(got.Policies[0].Changes) != 1 {
		t.Fatalf("%+v", got)
	}
	sameFiles(t, before)
	if got = projectJSON(t, 0, "connect", "-base", *got.Base, ".", "web", "db", "5432"); got.Check != "Pass" {
		t.Fatalf("%+v", got)
	}
}
