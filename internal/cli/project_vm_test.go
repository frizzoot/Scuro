package cli

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"scuro/internal/app"
	"scuro/internal/daemon"
	"scuro/internal/helperipc"
	"scuro/internal/policy"
)

type projectHelper struct{}

func (projectHelper) Do(req helperipc.Request) (*helperipc.Response, error) {
	if req.Op != helperipc.OpList && req.Op != helperipc.OpStorageNameCheck {
		return nil, fmt.Errorf("unexpected helper operation %s", req.Op)
	}
	return &helperipc.Response{}, nil
}

// projectDaemon runs a real daemon with the access example saved as the
// stopped VMs web, api and db. No guest starts.
func projectDaemon(t *testing.T) *daemon.Daemon {
	t.Helper()
	t.Setenv("HOME", t.TempDir())
	d := typedSecretBackend(t)
	d.Helper = projectHelper{}
	var err error
	if d.Saved, err = daemon.OpenSaved(t.TempDir(), d.Log); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"web", "api", "db"} {
		if err := d.Saved.Put(daemon.SavedVM{Name: name, Policy: readProjectFile(t, accessFile(t, name)), Image: "base", Owner: os.Getuid()}); err != nil {
			t.Fatal(err)
		}
	}
	return d
}

func savedNetwork(t *testing.T, d *daemon.Daemon, name string) policy.Network {
	t.Helper()
	v, ok := d.Saved.Get(name)
	if !ok {
		t.Fatalf("no saved VM %s", name)
	}
	p, err := policy.Parse([]byte(v.Policy))
	if err != nil {
		t.Fatal(err)
	}
	return p.Network
}

// The order a user follows: create a project, add VMs, connect them. Each
// step leaves the project passing its check.
func TestProjectVMMembers(t *testing.T) {
	d := projectDaemon(t)
	dir, _ := app.PersonalProjects()
	path := func(name string) string { return filepath.Join(dir, name, app.ProjectFile) }
	projectRun(t, 0, "create", "app")
	projectRun(t, 1, "create", "app")
	projectRun(t, 1, "create", "../bad")
	if _, errs := projectRun(t, 2, "check", "app"); !strings.Contains(errs, "The project has no members") {
		t.Fatal(errs)
	}
	if _, errs := projectRun(t, 2, "check", "other"); !strings.Contains(errs, "No project is named other") {
		t.Fatal(errs)
	}
	out, _ := projectRun(t, 0, "add", "app", "web")
	if !strings.Contains(out, "OK: Added web to app") || !strings.Contains(out, "Added  web to api on port 8080") || !strings.Contains(out, "Check  Pass") {
		t.Fatal(out)
	}
	projectRun(t, 0, "add", "app", "api")
	projectRun(t, 0, "add", "app", "db")
	projectRun(t, 1, "add", "app", "web")
	projectRun(t, 1, "add", "app", "missing")
	if r := checkJSON(t, 0, "app"); r.Status != "Pass" || len(r.Members) != 3 || r.Routes != 2 || !r.IsVMMember("db") {
		t.Fatalf("%+v", r)
	}
	if out, _ := projectRun(t, 0, "show", "app"); !strings.Contains(out, "api     VM    Saved VM") || !strings.Contains(out, "web   api  8080") {
		t.Fatal(out)
	}
	if out, _ := projectRun(t, 0, "ls"); !strings.Contains(out, "app      Pass   3        2") {
		t.Fatal(out)
	}

	// Connect changes both saved policies and the project.
	out, _ = projectRun(t, 0, "connect", "app", "web", "db", "5432")
	if !strings.Contains(out, "Policy  db: Saved for the next start") || !strings.Contains(out, "Check   Pass") {
		t.Fatal(out)
	}
	if n := savedNetwork(t, d, "web"); !slices.Contains(n.Routes, policy.Route{To: "db", Port: 5432}) {
		t.Fatal(n.Routes)
	}
	if n := savedNetwork(t, d, "db"); !slices.Contains(n.Listen[0].From, "web") {
		t.Fatal(n.Listen)
	}
	projectRun(t, 0, "disconnect", "app", "web", "db", "5432")
	if n := savedNetwork(t, d, "db"); !slices.Equal(n.Listen[0].From, []string{"api"}) {
		t.Fatal(n.Listen)
	}
	checkJSON(t, 0, "app")

	// A change to a member's policy elsewhere is checked at once.
	file := filepath.Join(t.TempDir(), "db.json")
	writeProjectFile(t, file, readProjectFile(t, accessFile(t, "db-host")))
	var o, e bytes.Buffer
	if rc := run([]string{"policy", "apply", "-y", "db", file}, &o, &e); rc != 0 || !strings.Contains(e.String(), "Warning: The check of project app fails") {
		t.Fatalf("%d %s %s", rc, &o, &e)
	}
	projectRun(t, 1, "check", "app")
	projectRun(t, 0, "accept", "app")
	if p := parseProjectFile(t, path("app")); !slices.Equal(p.HostExec, []string{"db"}) {
		t.Fatal(p.HostExec)
	}

	// Removing a member keeps the routes another member still gives. The
	// access that stays is listed and asked about first; -y answers yes.
	out, _ = projectRun(t, 0, "remove", "-dry-run", "app", "api")
	for _, want := range []string{"Removal of api from app", "The VM and its policy stay as they are", "Still Allowed", "by both policies", "Nothing was changed"} {
		if !strings.Contains(out, want) {
			t.Fatalf("review lacks %q:\n%s", want, out)
		}
	}
	if p := parseProjectFile(t, path("app")); len(p.Members) != 3 {
		t.Fatal("the review changed the project", p)
	}
	projectRun(t, 2, "remove", "app", "api")
	out, _ = projectRun(t, 0, "remove", "-y", "app", "api")
	if !strings.Contains(out, "OK: Removed api from app") || !strings.Contains(out, "Check  Pass") {
		t.Fatal(out)
	}
	if p := parseProjectFile(t, path("app")); len(p.Routes) != 2 || len(p.Members) != 2 {
		t.Fatal(p)
	}
	projectRun(t, 1, "remove", "app", "api")
	projectRun(t, 0, "add", "app", "api")

	projectRun(t, 1, "rename", "app", "app")
	projectRun(t, 0, "create", "other")
	projectRun(t, 1, "rename", "app", "other")
	projectRun(t, 0, "rename", "app", "moved")
	checkJSON(t, 0, "moved")
}

func TestProjectClone(t *testing.T) {
	d := projectDaemon(t)
	dir, _ := app.PersonalProjects()
	projectRun(t, 0, "create", "app")
	clone := func(rc int, args ...string) (string, string) {
		t.Helper()
		var out, errs bytes.Buffer
		if got := run(append([]string{"clone"}, args...), &out, &errs); got != rc {
			t.Fatalf("%q: rc %d output %s %s", args, got, &out, &errs)
		}
		return out.String(), errs.String()
	}
	clone(1, "web", "bad", "-project", "missing")
	if _, ok := d.Saved.Get("bad"); ok {
		t.Fatal("a failed preflight cloned the VM")
	}
	out, _ := clone(0, "web", "copy", "-project", "app")
	if !strings.Contains(out, "OK: Added copy to app") || !strings.Contains(out, "Added  copy to api on port 8080") {
		t.Fatal(out)
	}
	out, _ = clone(0, "web", "copy2", "-project", "app", "-json")
	if !strings.Contains(out, `"name": "copy2"`) || !strings.Contains(out, `"source": "web"`) || !strings.Contains(out, `"project": "app"`) {
		t.Fatal(out)
	}
	clone(0, "web", "free")
	r := app.ReadProject(filepath.Join(dir, "app"), nil)
	if len(r.Members) != 2 || !r.IsVMMember("copy") || r.IsVMMember("free") {
		t.Fatalf("%+v", r)
	}

	// A label change leaves the project alone; removing a VM follows into it.
	before := readProjectFile(t, filepath.Join(dir, "app", app.ProjectFile))
	if rc := run([]string{"rename", "copy", "Copy of Web"}, io.Discard, io.Discard); rc != 0 {
		t.Fatalf("rename rc %d", rc)
	}
	if after := readProjectFile(t, filepath.Join(dir, "app", app.ProjectFile)); after != before {
		t.Fatalf("a label change rewrote the project:\n%s\n%s", before, after)
	}
	if sv, _ := d.Saved.Get("copy"); sv.Label != "Copy of Web" {
		t.Fatalf("label not saved: %+v", sv)
	}
	app.RemoveFromProjects("copy")
	if p := parseProjectFile(t, filepath.Join(dir, "app", app.ProjectFile)); len(p.Members) != 1 || len(p.Routes) != 1 {
		t.Fatal(p)
	}
}

// A VM that was saved but could not join stays saved, and the project is
// unchanged.
func TestProjectJoinFailure(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	path, err := app.CreateEmptyProject("target")
	if err != nil {
		t.Fatal(err)
	}
	before := readProjectFile(t, path)
	be := func(req helperipc.Request) (*helperipc.Response, error) {
		if req.Op != helperipc.OpPolicies {
			t.Fatalf("unexpected request %s", req.Op)
		}
		return nil, errors.New("lost connection")
	}
	saved := false
	_, err = app.JoinProject(be, "target", "copy", func() error { saved = true; return nil })
	var join *app.JoinError
	if !saved || !errors.As(err, &join) || !strings.Contains(err.Error(), "The VM is saved without a project") || readProjectFile(t, path) != before {
		t.Fatal(err)
	}
	if _, err := app.JoinProject(be, "target", "bad name", func() error { t.Fatal("saved a VM the project refuses"); return nil }); err == nil {
		t.Fatal("joined with a bad name")
	}
}

// rm -dry-run leaves every project as it is, and names a project that could
// not be read. rm removes the VM from its projects and does not report the
// same problem twice.
func TestRemoveVMLeavesProjects(t *testing.T) {
	projectDaemon(t)
	dir, _ := app.PersonalProjects()
	projectRun(t, 0, "create", "app")
	projectRun(t, 0, "add", "app", "web")
	projectRun(t, 0, "add", "app", "api")
	if err := os.MkdirAll(filepath.Join(dir, "old"), 0700); err != nil {
		t.Fatal(err)
	}
	writeProjectFile(t, filepath.Join(dir, "old", app.ProjectFile), `{"version": 1, "policies": []}`)
	members := func() int { return len(parseProjectFile(t, filepath.Join(dir, "app", app.ProjectFile)).Members) }

	var out, errs bytes.Buffer
	if rc := run([]string{"rm", "-dry-run", "web"}, &out, &errs); rc != 0 {
		t.Fatalf("rc %d\n%s%s", rc, &out, &errs)
	}
	if !strings.Contains(out.String(), "Removal of web") || !strings.Contains(out.String(), "Nothing was removed") ||
		strings.Count(errs.String(), "Warning:") != 1 || !strings.Contains(errs.String(), `unknown field "policies"`) {
		t.Fatalf("%s%s", &out, &errs)
	}
	if strings.Contains(out.String(), "Removed it from the project") || members() != 2 {
		t.Fatalf("a dry run changed the project: %d members\n%s", members(), &out)
	}
	out.Reset()
	errs.Reset()
	if rc := run([]string{"rm", "-json", "-dry-run", "web"}, &out, &errs); rc != 0 || !strings.Contains(out.String(), `"issues": [`) || members() != 2 {
		t.Fatalf("rc %d members %d\n%s%s", rc, members(), &out, &errs)
	}
	out.Reset()
	errs.Reset()
	if rc := run([]string{"rm", "-y", "web"}, &out, &errs); rc != 0 {
		t.Fatalf("rc %d\n%s%s", rc, &out, &errs)
	}
	if !strings.Contains(out.String(), "Removed it from the project app") || members() != 1 || strings.Count(errs.String(), `unknown field "policies"`) != 1 {
		t.Fatalf("members %d\n%s%s", members(), &out, &errs)
	}
}

// Deleting a project shows what goes, only the project file, and what
// stays: every VM with its saved policy, the access the policies give, and
// any other file in the directory. It deletes only a personal project, and
// only by a review that is still true, the project file byte for byte.
func TestProjectDelete(t *testing.T) {
	d := projectDaemon(t)
	dir, _ := app.PersonalProjects()
	projectRun(t, 0, "create", "app")
	for _, vm := range []string{"web", "api", "db"} {
		projectRun(t, 0, "add", "app", vm)
	}
	appDir := filepath.Join(dir, "app")
	writeProjectFile(t, filepath.Join(appDir, "notes.txt"), "kept by hand\n")
	before := savedNetwork(t, d, "web")

	out, _ := projectRun(t, 0, "delete", "-dry-run", "app")
	for _, want := range []string{"Deletion of the project app", "Deleted        The project file ~/.config/scuro/projects/app/scuro.json",
		"Directory      ~/.config/scuro/projects/app. Kept, with 1 other file: notes.txt",
		"Kept           The VMs api, db, web, with their saved policies, vaults and disks", "Access         Unchanged. Deleting a project changes no policy",
		"Still Allowed  web to api on port 8080", "Nothing was deleted"} {
		if !strings.Contains(out, want) {
			t.Fatalf("review lacks %q:\n%s", want, out)
		}
	}
	out, _ = projectRun(t, 0, "delete", "-dry-run", "-json", "app")
	if !strings.Contains(out, `"dry_run": true`) || !strings.Contains(out, `"kept_vms": [`) || !strings.Contains(out, `"notes.txt"`) || !strings.Contains(out, `"folder": false`) {
		t.Fatal(out)
	}
	projectRun(t, 2, "delete", "app")
	projectRun(t, 2, "delete", "-json", "app")
	if _, err := os.Stat(filepath.Join(appDir, app.ProjectFile)); err != nil {
		t.Fatal("a refused deletion deleted the project:", err)
	}

	// A review that is no longer true deletes nothing: a project file
	// changed in place, or another file in the directory.
	record := filepath.Join(appDir, app.ProjectFile)
	for _, change := range []func(){
		func() { writeProjectFile(t, record, readProjectFile(t, record)+"\n") },
		func() { writeProjectFile(t, filepath.Join(appDir, "later.txt"), "added after the review\n") },
	} {
		review, err := ReadProjectDeletion(app.DaemonCall, "app")
		if err != nil {
			t.Fatal(err)
		}
		change()
		if _, err := app.DeleteProject(app.DaemonCall, "app", review.Base()); !errors.Is(err, app.ErrProjectChanged) {
			t.Fatalf("err %v", err)
		}
		if _, err := os.Stat(record); err != nil {
			t.Fatal("a stale review deleted the project:", err)
		}
	}

	out, _ = projectRun(t, 0, "delete", "-y", "app")
	if !strings.Contains(out, "OK: Deleted the project app") || !strings.Contains(out, "Directory  Kept, with the other files") || !strings.Contains(out, "No VM or policy was changed") {
		t.Fatal(out)
	}
	if _, err := os.Stat(record); !os.IsNotExist(err) {
		t.Fatal("the project file is still there:", err)
	}
	for _, f := range []string{"notes.txt", "later.txt"} {
		if _, err := os.Stat(filepath.Join(appDir, f)); err != nil {
			t.Fatalf("%s was deleted: %v", f, err)
		}
	}
	if out, _ := projectRun(t, 0, "ls"); strings.Contains(out, "app") {
		t.Fatal("the deleted project is listed:", out)
	}
	if after := savedNetwork(t, d, "web"); !reflect.DeepEqual(after, before) {
		t.Fatalf("the policy changed:\n%+v\n%+v", before, after)
	}
	for _, vm := range []string{"web", "api", "db"} {
		if _, ok := d.Saved.Get(vm); !ok {
			t.Fatalf("%s was removed", vm)
		}
	}
	// The name is free again, and the files stay with the new project.
	projectRun(t, 0, "create", "app")
	if _, err := os.Stat(filepath.Join(appDir, "notes.txt")); err != nil {
		t.Fatal(err)
	}

	// An empty project goes with its directory.
	projectRun(t, 0, "create", "empty")
	out, _ = projectRun(t, 0, "delete", "-y", "empty")
	if !strings.Contains(out, "Directory  Deleted") {
		t.Fatal(out)
	}
	if _, err := os.Stat(filepath.Join(dir, "empty")); !os.IsNotExist(err) {
		t.Fatal("the empty directory is still there:", err)
	}

	// A project file that cannot be read is deleted all the same.
	if err := os.MkdirAll(filepath.Join(dir, "old"), 0700); err != nil {
		t.Fatal(err)
	}
	writeProjectFile(t, filepath.Join(dir, "old", app.ProjectFile), `{"version": 1, "policies": []}`)
	out, errs := projectRun(t, 0, "delete", "-dry-run", "old")
	if !strings.Contains(out, "The members are not known: the project file cannot be read") ||
		!strings.Contains(errs, `Warning: The project file cannot be read`) || !strings.Contains(errs, `unknown field "policies"`) {
		t.Fatalf("%s%s", out, errs)
	}
	projectRun(t, 0, "delete", "-y", "old")

	// A directory without a project file is not a project.
	notes := filepath.Join(dir, "notes")
	if err := os.MkdirAll(notes, 0700); err != nil {
		t.Fatal(err)
	}
	writeProjectFile(t, filepath.Join(notes, "todo.txt"), "mine\n")
	if _, errs := projectRun(t, 1, "delete", "-dry-run", notes); !strings.Contains(errs, "has no project file") {
		t.Fatal(errs)
	}
	projectRun(t, 1, "delete", "-y", notes)
	projectRun(t, 1, "delete", "-y", "notes")
	if _, err := os.Stat(filepath.Join(notes, "todo.txt")); err != nil {
		t.Fatal(err)
	}

	// More files than a review lists: they all stay.
	projectRun(t, 0, "create", "big")
	for i := range app.MaxListedFiles + 1 {
		writeProjectFile(t, filepath.Join(dir, "big", fmt.Sprintf("f%04d", i)), "")
	}
	out, _ = projectRun(t, 0, "delete", "-dry-run", "big")
	// The bounded directory read can omit any one of the 1001 files.
	// Check the sorted preview without depending on filesystem order.
	_, preview, found := strings.Cut(out, "Kept, with more than 1000 other files: ")
	list, _, more := strings.Cut(preview, ", and more")
	names := strings.Split(list, ", ")
	if !found || !more || len(names) != 5 || !slices.IsSorted(names) {
		t.Fatal(out)
	}
	for i, name := range names {
		if (i > 0 && name == names[i-1]) || (name != fmt.Sprintf("f%04d", i) && name != fmt.Sprintf("f%04d", i+1)) {
			t.Fatalf("unexpected preview: %v", names)
		}
	}
	projectRun(t, 0, "delete", "-y", "big")
	if entries, _ := os.ReadDir(filepath.Join(dir, "big")); len(entries) != app.MaxListedFiles+1 {
		t.Fatalf("%d files left", len(entries))
	}

	// A project directory elsewhere belongs to the user: only its file says so.
	other := t.TempDir()
	writeProjectFile(t, filepath.Join(other, app.ProjectFile), `{"version": 1, "members": [], "routes": [], "host_exec": []}`)
	if _, errs := projectRun(t, 1, "delete", "-y", other); !strings.Contains(errs, "outside the personal projects") {
		t.Fatal(errs)
	}
	if _, err := os.Stat(filepath.Join(other, app.ProjectFile)); err != nil {
		t.Fatal(err)
	}
	projectRun(t, 1, "delete", "-y", "missing")
}

// Project commands take a VM as every VM command does: its hostname, its
// exact label or @HOSTNAME. A text that names two VMs changes nothing.
// remove, connect and disconnect look among the project's members.
func TestProjectCommandsTakeLabels(t *testing.T) {
	d := projectDaemon(t)
	dir, _ := app.PersonalProjects()
	path := filepath.Join(dir, "app", app.ProjectFile)
	for name, label := range map[string]string{"api": "Fast Cache", "db": "web"} {
		if _, err := d.Saved.SetLabel(name, label); err != nil {
			t.Fatal(err)
		}
	}
	projectRun(t, 0, "create", "app")
	members := func() []string {
		var names []string
		for _, m := range parseProjectFile(t, path).Members {
			names = append(names, m.Name)
		}
		return names
	}
	if out, _ := projectRun(t, 0, "add", "app", "Fast Cache"); !strings.Contains(out, "OK: Added api to app") {
		t.Fatal(out)
	}
	// web is the hostname of one VM and the label of another.
	if _, errs := projectRun(t, 1, "add", "app", "web"); !strings.Contains(errs, "More than one VM has the label or hostname web: @db, @web") {
		t.Fatal(errs)
	}
	if got := members(); !slices.Equal(got, []string{"api"}) {
		t.Fatalf("an ambiguous add changed the project: %v", got)
	}
	projectRun(t, 0, "add", "app", "@web")
	projectRun(t, 0, "add", "app", "@db")

	// Among the members, web is still two VMs.
	before := readProjectFile(t, path)
	if _, errs := projectRun(t, 1, "connect", "app", "web", "@db", "6000"); !strings.Contains(errs, "More than one VM has the label or hostname web") {
		t.Fatal(errs)
	}
	if n := savedNetwork(t, d, "web"); slices.Contains(n.Routes, policy.Route{To: "db", Port: 6000}) || readProjectFile(t, path) != before {
		t.Fatal("an ambiguous connect changed a policy or the project")
	}
	out, _ := projectRun(t, 0, "connect", "app", "Fast Cache", "@db", "6000")
	if !strings.Contains(out, "Connected api to db on port 6000") {
		t.Fatal(out)
	}
	if n := savedNetwork(t, d, "api"); !slices.Contains(n.Routes, policy.Route{To: "db", Port: 6000}) {
		t.Fatal(n.Routes)
	}
	projectRun(t, 1, "disconnect", "app", "Fast Cache", "web", "6000")
	projectRun(t, 0, "disconnect", "app", "Fast Cache", "@db", "6000")
	if n := savedNetwork(t, d, "api"); slices.Contains(n.Routes, policy.Route{To: "db", Port: 6000}) {
		t.Fatal(n.Routes)
	}

	// Remove names the member by its label too, and refuses a text that
	// names two.
	projectRun(t, 1, "remove", "-y", "app", "web")
	if out, _ := projectRun(t, 0, "remove", "-y", "app", "Fast Cache"); !strings.Contains(out, "OK: Removed api from app") {
		t.Fatal(out)
	}
	if got := members(); !slices.Equal(got, []string{"db", "web"}) {
		t.Fatalf("members: %v", got)
	}
	// A label outside the project is not a member.
	if _, errs := projectRun(t, 1, "connect", "app", "Fast Cache", "@db", "80"); !strings.Contains(errs, `The VM "Fast Cache" is not in app`) {
		t.Fatal(errs)
	}

	// Without the list of VMs, only @HOSTNAME works.
	old := app.DaemonSocket
	app.DaemonSocket = filepath.Join(t.TempDir(), "gone.sock")
	_, errs := projectRun(t, 1, "remove", "-y", "app", "db")
	app.DaemonSocket = old
	if !strings.Contains(errs, "The list of VMs is not available") || !strings.Contains(errs, "use @db") {
		t.Fatal(errs)
	}
	if got := members(); !slices.Equal(got, []string{"db", "web"}) {
		t.Fatalf("members: %v", got)
	}
}
