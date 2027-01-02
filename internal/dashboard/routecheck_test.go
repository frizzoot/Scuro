package dashboard

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"scuro/internal/app"
	"scuro/internal/helperipc"
)

const (
	rcWeb = `{"version":1,"name":"web","image":{"min_tier":"native"},"resources":{"vcpus":1,"memory_mib":256},"gpu":{"mode":"none"},
	 "network":{"routes":[{"to":"db","port":5432}],"local_ports":[{"local":15432,"to":"db","port":5432}]}}`
	rcDB = `{"version":1,"name":"db","image":{"min_tier":"native"},"resources":{"vcpus":1,"memory_mib":256},"gpu":{"mode":"none"},
	 "network":{"listen":[{"port":5432,"from":["web"]}]}}`
)

func TestPolicyPageChecksRoutesWithOtherFiles(t *testing.T) {
	for _, tc := range []struct {
		web  string
		want []string
	}{
		{rcWeb, []string{"Routes between policy files (the files only, not running VMs):", "Agreed      web → db, port 5432", "Local port 15432 in web"}},
		{strings.Replace(rcWeb, `"name":"web"`, `"name":"web-2"`, 1), []string{"Blocked     web-2 → db, port 5432",
			"db allows web, not web-2", `db.json, add "web-2" to the "from" list of port 5432 in network.listen`}},
	} {
		m := testModel()
		m.color, m.w, m.h = true, 80, 40
		dir := t.TempDir()
		os.WriteFile(filepath.Join(dir, "web.json"), []byte(tc.web), 0o644)
		os.WriteFile(filepath.Join(dir, "db.json"), []byte(rcDB), 0o644)
		m.setPolicies(scanPolicies(dir), nil)
		m.polFirst = app.PolicyPaths(m.polFiles, []string{dir})
		m.mode = modePolicies
		for i, f := range m.polFiles {
			if f.File == "web.json" {
				m.polSel = i
			}
		}
		press(m, "\r")
		out := plainRender(m)
		for _, want := range tc.want {
			if !strings.Contains(strings.Join(strings.Fields(out), " "), strings.Join(strings.Fields(want), " ")) {
				t.Errorf("page lacks %q:\n%s", want, out)
			}
		}
	}
}

// policyPageText renders the page of the file named file among the files
// written to dirs (name -> text, one map per directory).
func policyPageText(t *testing.T, file string, dirs ...map[string]string) string {
	t.Helper()
	return pageOf(policyDirsModel(t, dirs...), file)
}

// policyDirsModel scans the files written to dirs as the dashboard does.
func policyDirsModel(t *testing.T, dirs ...map[string]string) *dashModel {
	t.Helper()
	var paths []string
	for _, files := range dirs {
		dir := t.TempDir()
		for name, text := range files {
			os.WriteFile(filepath.Join(dir, name), []byte(text), 0o644)
		}
		paths = append(paths, dir)
	}
	return scannedModel(paths)
}

func scannedModel(paths []string) *dashModel {
	m := testModel()
	m.color, m.w, m.h = true, 100, 60
	files, issues := app.ScanPolicyDirs(paths)
	m.setPolicies(files, nil)
	m.polIssues, m.polFirst = issues, app.PolicyPaths(files, paths)
	return m
}

// pageOf opens the page of the first file named file and returns its text.
func pageOf(m *dashModel, file string) string {
	m.mode, m.polSel = modePolicies, -1
	for i, f := range m.polFiles {
		if f.File == file && m.polSel < 0 {
			m.polSel = i
		}
	}
	press(m, "\r")
	return strings.Join(strings.Fields(plainRender(m)), " ")
}

// The other end of a route is the file `scuro create -from` would use, whatever
// other files declare the same name and however they are named.
func TestPolicyPageChoosesTheOtherFileLikeTheCommandLine(t *testing.T) {
	other := strings.Replace(rcDB, `["web"]`, `["other"]`, 1)
	for _, backup := range []string{"backup.json", "z-backup.json"} {
		out := policyPageText(t, "web.json", map[string]string{"web.json": rcWeb, backup: rcDB, "db.json": other})
		if !strings.Contains(out, "Blocked web → db, port 5432") || !strings.Contains(out, "/db.json") ||
			strings.Contains(out, "Agreed") {
			t.Errorf("with %s:\n%s", backup, out)
		}
	}
	// The same name in two directories: the first directory wins.
	out := policyPageText(t, "web.json", map[string]string{"web.json": rcWeb, "db.json": other}, map[string]string{"db.json": rcDB})
	if !strings.Contains(out, "Blocked web → db, port 5432") || strings.Contains(out, "Agreed") {
		t.Errorf("two directories:\n%s", out)
	}
	// Several files name db and none is db.json: no file is chosen.
	out = policyPageText(t, "web.json", map[string]string{"web.json": rcWeb, "a.json": rcDB, "b.json": other})
	if !strings.Contains(out, "Ambiguous web → db, port 5432") || !strings.Contains(out, "Several files name db:") {
		t.Errorf("ambiguous:\n%s", out)
	}
	// One file names db: it is used.
	out = policyPageText(t, "web.json", map[string]string{"web.json": rcWeb, "backup.json": rcDB})
	if !strings.Contains(out, "Agreed web → db, port 5432") || !strings.Contains(out, "Checked with") {
		t.Errorf("one file:\n%s", out)
	}
	// A caller whose file routes to db shows on db's page.
	out = policyPageText(t, "db.json", map[string]string{"web.json": rcWeb, "db.json": other})
	if !strings.Contains(out, "Blocked web → db, port 5432") || !strings.Contains(out, `add "web" to the "from" list`) {
		t.Errorf("callee page:\n%s", out)
	}
}

// When the file that the command line uses for the other end cannot be
// checked, the route is Unknown with the reason, never Agreed through another
// file that names the same VM.
func TestPolicyPageNeverReplacesTheCommandLineFile(t *testing.T) {
	other := strings.Replace(rcDB, `["web"]`, `["other"]`, 1)
	check := func(name, out string, want ...string) {
		t.Helper()
		if strings.Contains(out, "Agreed") || !strings.Contains(out, "Unknown web → db, port 5432") {
			t.Errorf("%s:\n%s", name, out)
		}
		for _, w := range want {
			if !strings.Contains(out, w) {
				t.Errorf("%s lacks %q:\n%s", name, w, out)
			}
		}
	}
	check("invalid", policyPageText(t, "web.json", map[string]string{"web.json": rcWeb, "backup.json": rcDB, "db.json": `{"version":1`}),
		"/db.json is not a valid policy")
	check("another name", policyPageText(t, "web.json", map[string]string{"web.json": rcWeb, "backup.json": rcDB,
		"db.json": strings.Replace(rcDB, `"name":"db"`, `"name":"alt"`, 1)}), "/db.json is the policy of alt, not of db")

	// A file that cannot be read (root reads every file, so it is marked).
	m := policyDirsModel(t, map[string]string{"web.json": rcWeb, "backup.json": rcDB, "db.json": rcDB})
	for i := range m.polFiles {
		if m.polFiles[i].File == "db.json" {
			m.polFiles[i].Pol, m.polFiles[i].Unread = nil, "permission denied"
		}
	}
	check("unreadable", pageOf(m, "web.json"), "/db.json cannot be read: permission denied")

	// A link is the file the command line uses: it is read and checked.
	dir, elsewhere := t.TempDir(), t.TempDir()
	os.WriteFile(filepath.Join(elsewhere, "db.json"), []byte(other), 0o644)
	os.Symlink(filepath.Join(elsewhere, "db.json"), filepath.Join(dir, "db.json"))
	os.WriteFile(filepath.Join(dir, "web.json"), []byte(rcWeb), 0o644)
	os.WriteFile(filepath.Join(dir, "backup.json"), []byte(rcDB), 0o644)
	if out := pageOf(scannedModel([]string{dir}), "web.json"); !strings.Contains(out, "Blocked web → db, port 5432") || strings.Contains(out, "Agreed") {
		t.Errorf("link:\n%s", out)
	}

	// db.json in a second directory, after the first 200 files.
	first := map[string]string{"web.json": rcWeb, "backup.json": rcDB}
	for i := len(first); i < 200; i++ {
		first[fmt.Sprintf("p%03d.json", i)] = strings.Replace(rcDB, `"name":"db"`, fmt.Sprintf(`"name":"p%03d"`, i), 1)
	}
	m = policyDirsModel(t, first, map[string]string{"db.json": other})
	if len(m.polFiles) != 200 || len(m.polIssues) != 1 {
		t.Fatalf("%d files, issues %q", len(m.polFiles), m.polIssues)
	}
	check("past the limit", pageOf(m, "web.json"), "/db.json is not among the policy files read")
}

func TestEnterOnABlockedRouteShowsTheFix(t *testing.T) {
	m := netModel()
	for i, r := range m.routeRows() {
		if r.From == "web" && r.To == "db" {
			m.netSel[secRoutes] = i
		}
	}
	m.w, m.h = 80, 24
	press(m, "\r")
	fix := `in the policy of db, add "web" to the "from" list of port 5432 in network.listen`
	if m.mode != modeMenu || m.menu.items[0].label != "Back" || m.menu.items[1].label != "Remove Rule" {
		t.Fatalf("Enter: mode %v %+v", m.mode, m.menu.items)
	}
	// The whole change shows at 80 columns, over two lines.
	if out := strings.Join(strings.Fields(plainRender(m)), " "); !strings.Contains(out, fix) || !strings.Contains(out, "Status: Blocked") {
		t.Errorf("cut at 80 columns:\n%s", plainRender(m))
	}
	press(m, "\x1b")
	for i, r := range m.routeRows() {
		if r.From == "web" && r.To == "api" {
			m.netSel[secRoutes] = i
		}
	}
	press(m, "\r")
	if out := strings.Join(strings.Fields(plainRender(m)), " "); !strings.Contains(out, "Both policies allow it and both VMs run") {
		t.Fatalf("open route:\n%s", plainRender(m))
	}
}

// The change to a route between two VMs with the longest names is shown in
// full at 80x24.
func TestEnterShowsTheWholeFixForLongNames(t *testing.T) {
	caller, callee := "w"+strings.Repeat("e", 62), "d"+strings.Repeat("b", 62)
	m := testModel()
	m.color, m.w, m.h = true, 80, 24
	m.net, m.netLoaded = []helperipc.VMNet{
		{Name: caller, Running: true, E2E: true, Routes: []helperipc.NetRoute{{To: callee, Port: 5432}}},
		{Name: callee, Running: true, E2E: true, Listen: []helperipc.NetListen{{Port: 5432, From: []string{"other"}}}},
	}, true
	m.mode = modeNet
	for i, r := range m.routeRows() {
		if r.From == caller {
			m.netSel[secRoutes] = i
		}
	}
	press(m, "\r")
	want := "in the policy of " + callee + `, add "` + caller + `" to the "from" list of port 5432 in network.listen`
	out := plainRender(m)
	if got := strings.Join(strings.Fields(out), " "); !strings.Contains(got, want) {
		t.Errorf("cut at 80x24:\n%s", out)
	}
	if n := len(strings.Split(out, "\n")); n > 24 {
		t.Errorf("%d lines", n)
	}
}
