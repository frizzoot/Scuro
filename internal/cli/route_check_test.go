package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"scuro/internal/app"
	"scuro/internal/helperipc"
	"scuro/internal/policy"
)

const (
	routeWeb = `{"version":1,"name":"web","image":{"min_tier":"native"},"resources":{"vcpus":1,"memory_mib":256},"gpu":{"mode":"none"},
	 "network":{"routes":[{"to":"db","port":5432}],"local_ports":[{"local":15432,"to":"db","port":5432}]}}`
	routeDB = `{"version":1,"name":"db","image":{"min_tier":"native"},"resources":{"vcpus":1,"memory_mib":256},"gpu":{"mode":"none"},
	 "network":{"listen":[{"port":5432,"from":["web"]}]}}`
)

func routeEnd(t *testing.T, vm, file, text string) app.PolicyEnd {
	t.Helper()
	p, err := policy.Parse([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	if vm == "" {
		vm = p.Name
	}
	return app.PolicyEnd{VM: vm, File: file, Pol: p}
}

func TestCheckRoutesAgreeAndRename(t *testing.T) {
	rows := app.CheckRoutes([]app.PolicyEnd{routeEnd(t, "", "web.json", routeWeb), routeEnd(t, "", "db.json", routeDB)})
	if len(rows) != 1 || rows[0].Status != app.CheckAgreed || len(rows[0].LocalPorts) != 1 || rows[0].LocalPorts[0] != 15432 {
		t.Fatalf("matching pair: %+v", rows)
	}
	rows = app.CheckRoutes([]app.PolicyEnd{routeEnd(t, "web-2", "web.json", routeWeb), routeEnd(t, "", "db.json", routeDB)})
	if len(rows) != 1 {
		t.Fatalf("renamed caller: %+v", rows)
	}
	r := rows[0]
	if r.Status != app.StatusBlocked || r.Note != "db allows web, not web-2" || r.FixFile != "db.json" ||
		r.Fix != `Add "web-2" to the "from" list of port 5432 in network.listen` {
		t.Errorf("renamed caller: %+v", r)
	}
}

func TestCheckRoutesNamesTheSideToChange(t *testing.T) {
	noListen := strings.Replace(routeDB, `"listen":[{"port":5432,"from":["web"]}]`, `"listen":[{"port":6543,"from":["web"]}]`, 1)
	rows := app.CheckRoutes([]app.PolicyEnd{routeEnd(t, "", "web.json", routeWeb), routeEnd(t, "", "db.json", noListen)})
	var blocked []app.RouteCheck
	for _, r := range rows {
		if r.Status == app.StatusBlocked {
			blocked = append(blocked, r)
		}
	}
	if len(blocked) != 2 {
		t.Fatalf("want two blocked rows: %+v", rows)
	}
	// web -> db:5432: db does not serve the port. db allows web on 6543: web has no route.
	if blocked[0].To != "db" || blocked[0].Port != 5432 || blocked[0].FixFile != "db.json" ||
		blocked[0].Fix != `Add {"port": 5432, "from": ["web"]} to network.listen` {
		t.Errorf("missing listen: %+v", blocked[0])
	}
	if blocked[1].Port != 6543 || blocked[1].FixFile != "web.json" || blocked[1].Fix != `Add {"to": "db", "port": 6543} to network.routes` {
		t.Errorf("missing route: %+v", blocked[1])
	}

	off := strings.Replace(routeDB, `"network":{`, `"network":{"end_to_end":"off_insecure",`, 1)
	rows = app.CheckRoutes([]app.PolicyEnd{routeEnd(t, "", "web.json", routeWeb), routeEnd(t, "", "db.json", off)})
	if len(rows) != 1 || rows[0].Status != app.StatusBlocked || rows[0].FixFile != "db.json" || !strings.Contains(rows[0].Fix, "end_to_end") {
		t.Errorf("end to end: %+v", rows)
	}
}

func TestCheckRoutesLeavesOtherEndsUnknown(t *testing.T) {
	rows := app.CheckRoutes([]app.PolicyEnd{routeEnd(t, "", "web.json", routeWeb)})
	if len(rows) != 1 || rows[0].Status != app.CheckUnknown || rows[0].Note != "db is not among the files checked" {
		t.Errorf("server outside the files: %+v", rows)
	}
	rows = app.CheckRoutes([]app.PolicyEnd{routeEnd(t, "", "db.json", routeDB)})
	if len(rows) != 1 || rows[0].Status != app.CheckUnknown || rows[0].From != "web" {
		t.Errorf("caller outside the files: %+v", rows)
	}
	// A listen rule that refuses a caller among the files does not add an
	// Unknown row for the name it does allow.
	rows = app.CheckRoutes([]app.PolicyEnd{routeEnd(t, "web-2", "web.json", routeWeb), routeEnd(t, "", "db.json", routeDB)})
	if len(rows) != 1 {
		t.Errorf("renamed caller adds rows: %+v", rows)
	}
	remote := strings.Replace(routeDB, `"from":["web"]`, `"from":["web","lab/pi","host"]`, 1)
	rows = app.CheckRoutes([]app.PolicyEnd{routeEnd(t, "", "web.json", routeWeb), routeEnd(t, "", "db.json", remote)})
	var statuses []string
	for _, r := range rows {
		statuses = append(statuses, r.From+":"+r.Status)
	}
	if strings.Join(statuses, " ") != "lab/pi:Remote web:Agreed" {
		t.Errorf("remote and host callers: %v", statuses)
	}
}

func TestPolicyRoutesCommand(t *testing.T) {
	dir := t.TempDir()
	web, db := filepath.Join(dir, "web.json"), filepath.Join(dir, "db.json")
	os.WriteFile(web, []byte(routeWeb), 0o644)
	os.WriteFile(db, []byte(routeDB), 0o644)

	var out, errb bytes.Buffer
	if rc := policyCmd([]string{"routes", web, db}, &out, &errb); rc != 0 || !strings.Contains(out.String(), "OK: Checked 1 route") ||
		!strings.Contains(out.String(), "Local port 15432 in web") {
		t.Fatalf("matching pair: %d\n%s%s", rc, out.String(), errb.String())
	}

	out.Reset()
	errb.Reset()
	if rc := policyCmd([]string{"routes", "web-2=" + web, db}, &out, &errb); rc != 1 ||
		!strings.Contains(errb.String(), "Error: 1 of 1 route is blocked") ||
		!strings.Contains(errb.String(), `In `+db+`, add "web-2" to the "from" list of port 5432 in network.listen`) {
		t.Fatalf("renamed caller: %d\n%s%s", rc, out.String(), errb.String())
	}

	out.Reset()
	errb.Reset()
	if rc := policyCmd([]string{"routes", "-json", "web-2=" + web, db}, &out, &errb); rc != 1 {
		t.Fatalf("json: %d %s", rc, errb.String())
	}
	var doc struct {
		Schema   int `json:"schema_version"`
		Blocked  int `json:"blocked"`
		Policies []struct {
			VM, File string
		} `json:"policies"`
		Routes []app.RouteCheck `json:"routes"`
	}
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil || doc.Schema != 1 || doc.Blocked != 1 || len(doc.Routes) != 1 ||
		doc.Policies[0].VM != "web-2" || doc.Routes[0].FixFile != db {
		t.Fatalf("json: %v %+v\n%s", err, doc, out.String())
	}

	out.Reset()
	errb.Reset()
	if rc := policyCmd([]string{"routes", web, web}, &out, &errb); rc != 1 || !strings.Contains(errb.String(), "are both checked as the VM web") ||
		!strings.Contains(errb.String(), "Hint: Give one of them another VM name: NAME=") {
		t.Fatalf("same VM twice: %d %s", rc, errb.String())
	}

	out.Reset()
	errb.Reset()
	if rc := policyCmd([]string{"routes"}, &out, &errb); rc != 2 {
		t.Fatalf("no files: %d", rc)
	}
}

func TestBuildRoutesNamesTheFix(t *testing.T) {
	webNet := routeEnd(t, "", "", routeWeb)
	dbNet := routeEnd(t, "", "", strings.Replace(routeDB, `["web"]`, `["api"]`, 1))
	rows := app.BuildRoutes(netOf(webNet.Pol, dbNet.Pol))
	// api, which db lets in, is not shown: its row says only that its
	// policy is not available.
	if len(rows) != 2 || rows[1].Status != app.StatusBlocked || rows[1].FixVM != "db" ||
		rows[1].Fix != `Add "web" to the "from" list of port 5432 in network.listen` ||
		rows[0].From != "api" || rows[0].Status != app.StatusUnavailable || rows[0].Note != app.NoteFromUnavailable || rows[0].Unavailable != "from" {
		t.Errorf("rows: %+v", rows)
	}
}

// netOf describes stopped VMs with these policies, as the daemon does.
func netOf(ps ...*policy.Policy) []helperipc.VMNet {
	var out []helperipc.VMNet
	for _, p := range ps {
		v := helperipc.VMNet{Name: p.Name, E2E: p.Network.EndToEndOn()}
		for _, r := range p.Network.Routes {
			v.Routes = append(v.Routes, helperipc.NetRoute{To: r.To, Port: r.Port})
		}
		for _, l := range p.Network.Listen {
			v.Listen = append(v.Listen, helperipc.NetListen{Port: l.Port, From: l.From})
		}
		out = append(out, v)
	}
	return out
}

// VM=FILE renames the policy and checks it as scuro create does: a reserved
// name or a route to itself is refused before any change is suggested.
func TestPolicyRoutesChecksTheNameGiven(t *testing.T) {
	dir := t.TempDir()
	web, db := filepath.Join(dir, "web.json"), filepath.Join(dir, "db.json")
	os.WriteFile(web, []byte(routeWeb), 0o644)
	os.WriteFile(db, []byte(routeDB), 0o644)
	for _, c := range []struct{ arg, want string }{
		{"host=" + web, `"host" is reserved`},
		{"db=" + web, "cannot route to itself"},
		{"Web=" + web, "is not a valid VM name"},
		// "$VM=web.json" with VM unset.
		{"=" + web, "gives no VM name before ="},
	} {
		var out, errb bytes.Buffer
		if rc := policyCmd([]string{"routes", c.arg, db}, &out, &errb); rc != 1 || !strings.Contains(errb.String(), c.want) ||
			strings.Contains(out.String()+errb.String(), "add ") {
			t.Errorf("%s: %d\n%s%s", c.arg, rc, out.String(), errb.String())
		}
	}
	// A file whose name has = in it is still a file.
	t.Chdir(dir)
	os.WriteFile(filepath.Join(dir, "=web.json"), []byte(routeWeb), 0o644)
	var out, errb bytes.Buffer
	if rc := policyCmd([]string{"routes", "=web.json", db}, &out, &errb); rc != 0 || !strings.Contains(out.String(), "Agreed") {
		t.Errorf("=web.json: %d\n%s%s", rc, out.String(), errb.String())
	}
}

// Every local port that leads to a route is kept.
func TestCheckRoutesKeepsEveryLocalPort(t *testing.T) {
	two := strings.Replace(routeWeb, `"local_ports":[{"local":15432,"to":"db","port":5432}]`,
		`"local_ports":[{"local":15432,"to":"db","port":5432},{"local":25432,"to":"db","port":5432}]`, 1)
	rows := app.CheckRoutes([]app.PolicyEnd{routeEnd(t, "", "web.json", two), routeEnd(t, "", "db.json", routeDB)})
	if len(rows) != 1 || len(rows[0].LocalPorts) != 2 || rows[0].LocalText() != "Local ports 15432, 25432 in web" {
		t.Errorf("rows: %+v", rows)
	}
}
