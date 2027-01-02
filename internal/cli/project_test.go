package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"scuro/internal/app"
	"scuro/internal/policy"
)

func projectRun(t *testing.T, code int, args ...string) (string, string) {
	t.Helper()
	var out, errs bytes.Buffer
	if rc := run(append([]string{"project"}, args...), &out, &errs); rc != code {
		t.Fatalf("%v: exit %d, want %d: %s %s", args, rc, code, &out, &errs)
	}
	return out.String(), errs.String()
}

func writeProjectFile(t *testing.T, path, data string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
}

func readProjectFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// testDir is the package directory, where the tests start.
var testDir, _ = os.Getwd()

// accessFile is the absolute path of an access example or test variant, for
// tests that change directory.
func accessFile(t *testing.T, name string) string {
	t.Helper()
	dir := "../../examples/access"
	if strings.Contains(name, "-") {
		dir = "testdata/access"
	}
	return filepath.Join(testDir, dir, name+".json")
}

func parseProjectFile(t *testing.T, path string) *policy.Project {
	t.Helper()
	p, err := policy.ParseProject([]byte(readProjectFile(t, path)))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// checkJSON runs project check -json and returns its result.
func checkJSON(t *testing.T, code int, args ...string) app.ProjectResult {
	t.Helper()
	out, _ := projectRun(t, code, append([]string{"check", "-json"}, args...)...)
	var doc struct {
		Version int `json:"schema_version"`
		Project app.ProjectResult
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil || doc.Version != 1 {
		t.Fatalf("bad report: %v %s", err, out)
	}
	return doc.Project
}

// A directory of policy files becomes a project that lists the access they
// give. The check passes only while the policies give exactly that.
func TestProjectInitAndCheck(t *testing.T) {
	for _, tc := range []struct {
		name, web, api, db, status, found, detail string
		code                                      int
		accept                                    bool // project accept makes it pass
	}{
		{"original", "web", "api", "db", "Pass", "Agreed", "Checked 5 rules", 0, false},
		{"one side", "web-direct", "api", "db", "Fail", "Blocked", "does not work: db allows api, not web", 1, false},
		{"both sides", "web-direct", "api", "db-direct", "Fail", "Agreed", "does not list the route from web to db on port 5432", 1, true},
		{"listener only", "web", "api", "db-direct", "Fail", "Blocked", "web has no route to db", 1, false},
		{"host commands", "web", "api", "db-host", "Fail", "On", "Host commands are on for db", 1, true},
		{"missing", "web", "api", "", "Incomplete", "Unknown", "Cannot read the policy of db: db.json is missing", 2, false},
		// A known failure is the result even when another rule is unknown.
		{"failed and missing", "web", "", "db-host", "Fail", "On", "Host commands are on for db", 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("HOME", t.TempDir())
			t.Chdir(t.TempDir())
			names := []string{"web", "api", "db"}
			for _, name := range names {
				writeProjectFile(t, name+".json", readProjectFile(t, accessFile(t, name)))
			}
			preview, _ := projectRun(t, 0, "init", "web.json", "api.json", "db.json", "-dry-run")
			if _, err := os.Stat(app.ProjectFile); !os.IsNotExist(err) {
				t.Fatal("preview wrote project")
			}
			out, _ := projectRun(t, 0, "init")
			if preview != readProjectFile(t, app.ProjectFile) || !strings.Contains(out, "Route  web to api on port 8080") {
				t.Fatal("preview differs from saved project: " + out)
			}
			for i, file := range []string{tc.web, tc.api, tc.db} {
				path := names[i] + ".json"
				if file == "" {
					if err := os.Remove(path); err != nil {
						t.Fatal(err)
					}
				} else if file != names[i] {
					writeProjectFile(t, path, readProjectFile(t, accessFile(t, file)))
				}
			}
			out, errs := projectRun(t, tc.code, "check")
			text := out + errs
			marker := map[string]string{"Pass": "OK: Checked", "Fail": "Error: ", "Incomplete": "Warning: Cannot check"}[tc.status]
			if !strings.Contains(text, tc.detail) || !strings.Contains(text, marker) || strings.Contains(text, "accept") != tc.accept {
				t.Fatal(text)
			}
			r := checkJSON(t, tc.code)
			if r.Status != tc.status || !slices.ContainsFunc(r.Checks, func(c app.AccessCheck) bool { return c.Found == tc.found }) {
				t.Fatalf("%+v", r)
			}
			if tc.accept {
				// The hint previews: running it changes nothing, and the
				// same rule still fails.
				before := readProjectFile(t, app.ProjectFile)
				if out, _ := runHint(t, errs, 0); !strings.Contains(out, "Nothing was saved") {
					t.Fatal(out)
				}
				if readProjectFile(t, app.ProjectFile) != before {
					t.Fatal("the hint changed the project")
				}
				if out, errs := projectRun(t, tc.code, "check"); !strings.Contains(out+errs, tc.detail) {
					t.Fatal(out + errs)
				}
				projectRun(t, 0, "accept", "-dry-run")
				checkJSON(t, 1)
				projectRun(t, 0, "accept")
				checkJSON(t, 0)
				if out, _ := projectRun(t, 0, "accept"); !strings.Contains(out, "Nothing was changed") {
					t.Fatal(out)
				}
			}
			saved := readProjectFile(t, app.ProjectFile)
			projectRun(t, 1, "init")
			if saved != readProjectFile(t, app.ProjectFile) {
				t.Fatal("replaced project")
			}
		})
	}
}

// Accept refuses while a member's policy cannot be read: it would drop
// routes it cannot see.
func TestProjectAcceptNeedsEveryPolicy(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Chdir(t.TempDir())
	for _, name := range []string{"web", "api", "db"} {
		writeProjectFile(t, name+".json", readProjectFile(t, accessFile(t, name)))
	}
	projectRun(t, 0, "init")
	before := readProjectFile(t, app.ProjectFile)
	os.Remove("db.json")
	if _, errs := projectRun(t, 1, "accept"); !strings.Contains(errs, "The policy of db cannot be read") || readProjectFile(t, app.ProjectFile) != before {
		t.Fatal(errs)
	}
}

func TestProjectCheckPathsAndRecord(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	dir := t.TempDir()
	t.Chdir(dir)
	if err := os.Mkdir("policies", 0700); err != nil {
		t.Fatal(err)
	}
	writeProjectFile(t, "policies/client.json", routeWeb)
	writeProjectFile(t, "server.json", routeDB)
	writeProjectFile(t, "unrelated.json", "{}")
	projectRun(t, 0, "init", "policies/client.json", "server.json")
	t.Chdir(t.TempDir())
	projectRun(t, 0, "check", filepath.Join(dir, app.ProjectFile))
	projectRun(t, 0, "check", dir)
	const members = `{"version":1,"members":[{"name":"web","file":"policies/client.json"},{"name":"db","file":"server.json"}]`
	const route = `{"from":"web","to":"db","port":5432}`
	project := filepath.Join(dir, app.ProjectFile)
	for _, tc := range []struct {
		record, want string
		code         int
	}{
		{`,"routes":[],"host_exec":[]}`, "does not list the route from web to db", 1},
		{`,"routes":[` + route + `,` + strings.Replace(route, "5432", "1234", 1) + `],"host_exec":[]}`, "but the policies do not open it", 1},
		{`,"routes":[` + route + `],"host_exec":["db"]}`, "lists host commands for db", 1},
		{`,"routes":[` + route + `]}`, "Checked 3 rules", 0},
	} {
		writeProjectFile(t, project, members+tc.record)
		if out, errs := projectRun(t, tc.code, "check", project); !strings.Contains(out+errs, tc.want) {
			t.Fatal(out + errs)
		}
	}
	for _, tc := range []struct {
		db, want string
		code     int
	}{
		{strings.Replace(routeDB, `"web"`, `"web","lab/pi"`, 1), "does not list the route from lab/pi to db", 1},
		{strings.Replace(routeDB, `"web"`, `"web","backup"`, 1), "does not list the route from backup to db", 1},
		{strings.Replace(routeDB, "5432", "5000", 1), "does not work", 1},
	} {
		writeProjectFile(t, filepath.Join(dir, "server.json"), tc.db)
		if out, errs := projectRun(t, tc.code, "check", project); !strings.Contains(out+errs, tc.want) {
			t.Fatal(out + errs)
		}
	}
	// Routes to VMs outside the project and on paired hosts are recorded.
	writeProjectFile(t, filepath.Join(dir, "server.json"), strings.Replace(routeDB, `"web"`, `"web","backup","lab/pi"`, 1))
	projectRun(t, 0, "accept", dir)
	if p := parseProjectFile(t, project); len(p.Routes) != 3 {
		t.Fatal(p.Routes)
	}
	projectRun(t, 0, "check", dir)
	for _, bad := range []string{routeWeb, "{}"} {
		writeProjectFile(t, filepath.Join(dir, "server.json"), bad)
		if r := checkJSON(t, 2, project); r.Status != "Incomplete" || !slices.ContainsFunc(r.Members, func(m app.MemberState) bool { return m.Problem != "" }) {
			t.Fatalf("invalid policy accepted: %+v", r)
		}
	}
	writeProjectFile(t, project, `{"version":1,"members":[{"name":"db","file":"../db.json"}]}`)
	projectRun(t, 2, "check", project)
}

func TestProjectInitRefusesIncompleteOrAmbiguousInput(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Chdir(t.TempDir())
	if _, errs := projectRun(t, 2, "check"); !strings.Contains(errs, "This directory has no scuro.json") {
		t.Fatal(errs)
	}
	projectRun(t, 2, "init")
	writeProjectFile(t, "web.json", routeWeb)
	writeProjectFile(t, "db.json", routeWeb)
	projectRun(t, 2, "init")
	projectRun(t, 2, "init", "../outside.json")
	if _, err := os.Stat(app.ProjectFile); !os.IsNotExist(err) {
		t.Fatal("saved an invalid project")
	}
	outside := t.TempDir()
	writeProjectFile(t, filepath.Join(outside, "db.json"), routeDB)
	if err := os.Symlink(outside, "other"); err != nil {
		t.Fatal(err)
	}
	projectRun(t, 2, "init", "web.json", "other/db.json")
	writeProjectFile(t, app.ProjectFile, `{"version":1,"members":[{"name":"db","file":"other/db.json"}],"routes":[],"host_exec":[]}`)
	projectRun(t, 2, "check")
	// A route that does not work is never listed, and init says so.
	writeProjectFile(t, "db.json", strings.Replace(routeDB, "5432", "5000", 1))
	os.Remove(app.ProjectFile)
	if _, errs := projectRun(t, 0, "init", "web.json", "db.json"); !strings.Contains(errs, "Warning: The route from web to db on port 5432 does not work") {
		t.Fatal(errs)
	}
	if p := parseProjectFile(t, app.ProjectFile); len(p.Routes) != 0 {
		t.Fatal(p.Routes)
	}
}

func TestProjectPolicyDiscovery(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Chdir(t.TempDir())
	dirs := []string{"."}
	writeProjectFile(t, "db.json", `{"version":1,"name":"db","image":{"min_tier":"native"},"resources":{"vcpus":1,"memory_mib":256},"gpu":{"mode":"none"}}`)
	projectRun(t, 0, "init")
	projectRun(t, 0, "check")
	if files, _ := app.ScanPolicyDirs(dirs); len(files) != 1 || files[0].Pol == nil {
		t.Fatal(files)
	}
	if got := completionJSONNames(dirs); !slices.Equal(got, []string{"db"}) {
		t.Fatal(got)
	}
	for _, s := range []string{"{}", strings.Replace(routeWeb, `"web"`, `"scuro"`, 1)} {
		writeProjectFile(t, app.ProjectFile, s)
		if files, _ := app.ScanPolicyDirs(dirs); len(files) != 2 || !slices.Contains(completionJSONNames(dirs), "scuro") {
			t.Fatal("hid a non-project file")
		}
	}
}

// Connect and disconnect change both policy files and the route the
// project lists. A local port that leads to the route goes with it.
func TestProjectConnectFiles(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Chdir(t.TempDir())
	writeProjectFile(t, "web.json", routeWeb)
	writeProjectFile(t, "db.json", routeDB)
	writeProjectFile(t, "api.json", readProjectFile(t, accessFile(t, "api")))
	projectRun(t, 0, "init", "web.json", "db.json")
	projectRun(t, 1, "connect", ".", "web", "api", "8080") // api is not a member
	projectRun(t, 1, "connect", ".", "web", "web", "8080")
	projectRun(t, 1, "connect", ".", "web", "db", "0")
	out, _ := projectRun(t, 0, "connect", ".", "db", "web", "9000")
	if !strings.Contains(out, "OK: Connected db to web on port 9000") || !strings.Contains(out, "Check   Pass") {
		t.Fatal(out)
	}
	if !strings.Contains(readProjectFile(t, "db.json"), `"to": "web"`) || !strings.Contains(readProjectFile(t, "web.json"), `"port": 9000`) {
		t.Fatal("policies not changed")
	}
	if out, _ := projectRun(t, 0, "connect", ".", "db", "web", "9000"); !strings.Contains(out, "Nothing was changed") {
		t.Fatal(out)
	}
	out, _ = projectRun(t, 0, "disconnect", ".", "web", "db", "5432")
	if !strings.Contains(out, "Removed  web to db on port 5432") || strings.Contains(readProjectFile(t, "web.json"), "15432") ||
		strings.Contains(readProjectFile(t, "db.json"), "5432") {
		t.Fatal(out)
	}
	if p := parseProjectFile(t, app.ProjectFile); len(p.Routes) != 1 || p.Routes[0] != (policy.ProjectRoute{From: "db", To: "web", Port: 9000}) {
		t.Fatal(p.Routes)
	}
	checkJSON(t, 0)
}

func TestEditNetworkKeepsOtherFields(t *testing.T) {
	add := func(n *app.NetRules) bool {
		n.Routes = append(n.Routes, policy.Route{To: "api", Port: 8080})
		return true
	}
	out, err := app.EditNetwork([]byte(routeWeb), add)
	if err != nil {
		t.Fatal(err)
	}
	p, err := policy.Parse(out)
	if err != nil || len(p.Network.Routes) != 2 || len(p.Network.LocalPorts) != 1 || p.Resources.MemoryMiB != 256 {
		t.Fatal(err, p)
	}
	if out, err := app.EditNetwork([]byte(routeWeb), func(*app.NetRules) bool { return false }); out != nil || err != nil {
		t.Fatal("changed a policy with no edit")
	}
	bad := func(n *app.NetRules) bool {
		n.Routes = append(n.Routes, policy.Route{To: "web", Port: 1})
		return true
	}
	if _, err := app.EditNetwork([]byte(routeWeb), bad); err == nil {
		t.Fatal("wrote a policy that routes to itself")
	}
	// A null network section is an empty one.
	null := routeDB[:strings.Index(routeDB, `"network"`)] + `"network": null}`
	out, err = app.EditNetwork([]byte(null), add)
	if p, perr := policy.Parse(out); err != nil || perr != nil || len(p.Network.Routes) != 1 {
		t.Fatal(err, perr, string(out))
	}
}

func TestProjectEditConflicts(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Chdir(t.TempDir())
	writeProjectFile(t, "web.json", routeWeb)
	writeProjectFile(t, "db.json", routeDB)
	projectRun(t, 0, "init")
	edit, err := app.OpenProjectEdit("")
	if err != nil {
		t.Fatal(err)
	}
	defer edit.Close()
	if second, err := app.OpenProjectEdit(""); err == nil {
		second.Close()
		t.Fatal("concurrent edit acquired lock")
	} else if !strings.Contains(err.Error(), "in progress") {
		t.Fatal(err)
	}
	newText := string(edit.Original) + "\n"
	writeProjectFile(t, app.ProjectFile, newText)
	if err := edit.Commit(); err == nil || readProjectFile(t, app.ProjectFile) != newText {
		t.Fatal("overwrote a concurrent edit")
	}
}

// Disconnect takes an end outside the project, such as an old VM name that
// a member's policy still allows. Connect needs two members.
func TestProjectDisconnectOutside(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Chdir(t.TempDir())
	writeProjectFile(t, "db.json", strings.Replace(routeDB, `"web"`, `"web","old"`, 1))
	projectRun(t, 0, "init", "db.json")
	projectRun(t, 1, "connect", ".", "old", "db", "5432")
	projectRun(t, 1, "disconnect", ".", "old", "gone", "5432")
	out, _ := projectRun(t, 0, "disconnect", ".", "old", "db", "5432")
	if !strings.Contains(out, "Removed  old to db on port 5432") || strings.Contains(readProjectFile(t, "db.json"), "old") {
		t.Fatal(out)
	}
	checkJSON(t, 0)
}

// A change is refused, with every file left as it was, when a policy is not
// one a check can read, or when an end is the host.
func TestProjectConnectRefusals(t *testing.T) {
	for _, tc := range []struct {
		name, from, to, db, want string
		removeWeb                bool
	}{
		{"wrong name", "web", "db", strings.Replace(routeDB, `"name":"db"`, `"name":"other"`, 1), "db.json names other, not db", false},
		{"null network", "web", "db", routeDB[:strings.Index(routeDB, `"network"`)] + `"network": null}`, "null is not allowed", false},
		{"missing caller", "web", "db", routeDB, "web.json is missing", true},
		{"host", "host", "db", routeDB, "The host is not a project member", false},
		{"bad name", "web", "Bad", routeDB, "The name Bad is not a hostname", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("HOME", t.TempDir())
			t.Chdir(t.TempDir())
			writeProjectFile(t, "web.json", routeWeb)
			writeProjectFile(t, "db.json", routeDB)
			projectRun(t, 0, "init")
			writeProjectFile(t, "db.json", tc.db)
			if tc.removeWeb {
				os.Remove("web.json")
			}
			before := map[string]string{}
			for _, f := range []string{"web.json", "db.json", app.ProjectFile} {
				before[f], _ = func() (string, error) { b, err := os.ReadFile(f); return string(b), err }()
			}
			op := "connect"
			if tc.name == "host" || tc.name == "bad name" {
				op = "disconnect"
			}
			if _, errs := projectRun(t, 1, op, ".", tc.from, tc.to, "9000"); !strings.Contains(errs, tc.want) {
				t.Fatal(errs)
			}
			for f, text := range before {
				if b, _ := os.ReadFile(f); string(b) != text {
					t.Fatalf("%s changed", f)
				}
			}
		})
	}
}

// Disconnect takes routes to and from a paired host out of the member's
// policy, as the project lists them.
func TestProjectDisconnectRemote(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Chdir(t.TempDir())
	writeProjectFile(t, "web.json", routeWeb[:strings.Index(routeWeb, `"network"`)]+
		`"network":{"remote":[{"peer":"lab","vm":"model","port":8080}],"listen":[{"port":22,"from":["host","lab/client"]}]}}`)
	projectRun(t, 0, "init")
	if p := parseProjectFile(t, app.ProjectFile); len(p.Routes) != 2 {
		t.Fatal(p.Routes)
	}
	projectRun(t, 0, "disconnect", ".", "web", "model.lab", "8080")
	projectRun(t, 0, "disconnect", ".", "lab/client", "web", "22")
	text := readProjectFile(t, "web.json")
	if strings.Contains(text, "model") || strings.Contains(text, "lab/client") || !strings.Contains(text, `"host"`) {
		t.Fatal(text)
	}
	if p := parseProjectFile(t, app.ProjectFile); len(p.Routes) != 0 {
		t.Fatal(p.Routes)
	}
	checkJSON(t, 0)
}

// A caller outside the project stays checked when a member asks for the
// same port and is refused.
func TestProjectKeepsOutsideCaller(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Chdir(t.TempDir())
	writeProjectFile(t, "db.json", strings.Replace(routeDB, `"web"`, `"backup"`, 1))
	writeProjectFile(t, "web.json", routeWeb[:strings.Index(routeWeb, `,`+"\n"+`	 "network"`)]+"}")
	projectRun(t, 0, "init")
	checkJSON(t, 0)
	writeProjectFile(t, "web.json", routeWeb) // web asks for db's port too
	r := checkJSON(t, 1)
	for _, c := range r.Checks {
		if c.From == "backup" && c.Result != app.AccessPass {
			t.Fatalf("%+v", c)
		}
	}
	if out, _ := projectRun(t, 0, "accept", "-dry-run"); strings.Contains(out, "backup") {
		t.Fatal(out)
	}
}

// runHint runs the scuro command of the Hint: line in text, as a shell
// would split it, and checks its exit status.
func runHint(t *testing.T, text string, code int) (string, string) {
	t.Helper()
	_, line, ok := strings.Cut(text, "Hint: ")
	line, _, _ = strings.Cut(line, "\n")
	_, cmd, found := strings.Cut(line, ": scuro ")
	if !ok || !found {
		t.Fatalf("no command hint in %q", text)
	}
	args := shellSplit(t, cmd)
	var out, errs bytes.Buffer
	if rc := run(args, &out, &errs); rc != code {
		t.Fatalf("%q: exit %d, want %d: %s %s", args, rc, code, &out, &errs)
	}
	return out.String(), errs.String()
}

// shellSplit splits a command line as sh does for plain words, single
// quotes and a leading ~/.
func shellSplit(t *testing.T, line string) []string {
	t.Helper()
	var words []string
	var w strings.Builder
	in, quoted := false, false
	for i := 0; i < len(line); i++ {
		c := line[i]
		switch {
		case quoted && c == '\'':
			quoted = false
		case quoted:
			w.WriteByte(c)
		case c == '\'':
			quoted, in = true, true
		case c == ' ':
			if in {
				words = append(words, w.String())
				w.Reset()
				in = false
			}
		case c == '\\' && i+1 < len(line):
			i++
			w.WriteByte(line[i])
			in = true
		case c == '~' && !in && strings.HasPrefix(line[i:], "~/"):
			w.WriteString(os.Getenv("HOME"))
			in = true
		default:
			w.WriteByte(c)
			in = true
		}
	}
	if quoted {
		t.Fatalf("unclosed quote in %q", line)
	}
	if in {
		words = append(words, w.String())
	}
	return words
}

// A hint names the project as one shell word that selects it again: a
// directory with a space or an apostrophe, below the current directory or below
// HOME, and the current directory itself.
func TestProjectHintPaths(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	work := t.TempDir()
	for _, tc := range []struct{ dir, from, want string }{
		{filepath.Join(work, "team one"), work, "'./team one'"},
		{filepath.Join(work, "it's here"), work, `'./it'\''s here'`},
		{filepath.Join(home, "team one"), "/", "~/'team one'"},
		{filepath.Join(work, "plain"), filepath.Join(work, "plain"), ""},
	} {
		if err := os.MkdirAll(tc.dir, 0700); err != nil {
			t.Fatal(err)
		}
		t.Chdir(tc.dir)
		for _, name := range []string{"web", "api", "db"} {
			writeProjectFile(t, name+".json", readProjectFile(t, accessFile(t, name)))
		}
		projectRun(t, 0, "init")
		writeProjectFile(t, "web.json", readProjectFile(t, accessFile(t, "web-direct")))
		writeProjectFile(t, "db.json", readProjectFile(t, accessFile(t, "db-direct")))
		before := readProjectFile(t, app.ProjectFile)
		t.Chdir(tc.from)
		_, errs := projectRun(t, 1, "check", tc.dir)
		if !strings.Contains(errs, "scuro project accept -dry-run "+tc.want+"\n") && !(tc.want == "" && strings.Contains(errs, "-dry-run\n")) {
			t.Fatalf("%s: %s", tc.dir, errs)
		}
		if out, _ := runHint(t, errs, 0); !strings.Contains(out, "Added  web to db on port 5432") {
			t.Fatal(out)
		}
		if readProjectFile(t, filepath.Join(tc.dir, app.ProjectFile)) != before {
			t.Fatal("the hint changed the project")
		}
	}
}

// A project path that is not there is reported as given, not as a problem
// of the project in the directory above it. Only a directory that exists can
// lack its scuro.json.
func TestProjectMissingPath(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Chdir(t.TempDir())
	if err := os.Mkdir("pair", 0700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"web", "api", "db"} {
		writeProjectFile(t, filepath.Join("pair", name+".json"), readProjectFile(t, accessFile(t, name)))
	}
	t.Chdir("pair")
	projectRun(t, 0, "init")
	t.Chdir("..")
	child, _ := filepath.Abs(filepath.Join("pair", "typo"))
	for _, args := range [][]string{{"check", "./pair/typo"}, {"show", "./pair/typo"}, {"accept", "./pair/typo"}, {"connect", "./pair/typo", "web", "db", "1"}} {
		code := 2
		if args[0] == "accept" || args[0] == "connect" {
			code = 1
		}
		if _, errs := projectRun(t, code, args...); !strings.Contains(errs, child+" does not exist") {
			t.Errorf("%v: %s", args, errs)
		}
	}
	if err := os.Mkdir(child, 0700); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"check", "./pair/typo"}, {"accept", "./pair/typo"}} {
		code := map[string]int{"check": 2, "accept": 1}[args[0]]
		if _, errs := projectRun(t, code, args...); !strings.Contains(errs, "No scuro.json in "+child+"\n") {
			t.Errorf("%v: %s", args, errs)
		}
	}
	projectRun(t, 0, "check", "./pair")
}

// Every collection in the JSON of project ls, check and show is a list,
// never null, for no projects, an empty project and one with members. An
// empty project says why it is Incomplete.
func TestProjectJSONCollections(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Chdir(t.TempDir())
	lists := func(code int, args ...string) map[string]any {
		t.Helper()
		out, _ := projectRun(t, code, args...)
		var doc map[string]any
		if err := json.Unmarshal([]byte(out), &doc); err != nil {
			t.Fatal(err, out)
		}
		return doc
	}
	isList := func(what string, v any) {
		t.Helper()
		if _, ok := v.([]any); !ok {
			t.Errorf("%s is %v, not a list", what, v)
		}
	}
	doc := lists(0, "ls", "-json")
	isList("projects", doc["projects"])
	isList("issues", doc["issues"])
	projectRun(t, 0, "create", "empty")
	for op, code := range map[string]int{"check": 2, "show": 0} {
		p := lists(code, op, "-json", "empty")["project"].(map[string]any)
		isList(op+" members", p["members"])
		isList(op+" checks", p["checks"])
		if p["reason"] != app.ReasonNoMembers || p["status"] != "Incomplete" {
			t.Errorf("%s: %v", op, p)
		}
	}
	if _, errs := projectRun(t, 2, "check", "empty"); !strings.Contains(errs, "scuro project add empty VM") || !strings.Contains(errs, "scuro create -project empty LABEL") {
		t.Error(errs)
	}
	for _, name := range []string{"web", "api", "db"} {
		writeProjectFile(t, name+".json", readProjectFile(t, accessFile(t, name)))
	}
	projectRun(t, 0, "init")
	r := checkJSON(t, 0)
	if r.Reason != "" || len(r.Checks) == 0 {
		t.Errorf("%+v", r)
	}
	doc = lists(0, "ls", "-json")
	isList("issues", doc["issues"])
	for _, p := range doc["projects"].([]any) {
		isList("members", p.(map[string]any)["members"])
		isList("checks", p.(map[string]any)["checks"])
	}
}
