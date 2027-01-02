package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"scuro/internal/app"
	"scuro/internal/firewall"
	"scuro/internal/helperipc"
)

func reportTestDeps() app.ReportDeps {
	now := time.Unix(1794572400, 0)
	be := func(r helperipc.Request) (*helperipc.Response, error) {
		switch r.Op {
		case helperipc.OpList:
			return &helperipc.Response{VMs: []helperipc.VMInfo{
				{Name: "web", Image: "base", State: helperipc.StateRunning, Health: helperipc.HealthOK, Started: now.Unix() - 3700, Owner: "agent",
					ChannelKeyExchange: "X25519MLKEM768"},
				{Name: "db", Image: "base", State: helperipc.StateStopped, Owner: "agent"},
			}}, nil
		case helperipc.OpImages:
			return &helperipc.Response{Images: []helperipc.ImageInfo{
				{Name: "base", Tier: "standard", Release: 3, Bytes: 500 << 20},
				{Name: "old", Error: "signature does not verify"},
			}}, nil
		case helperipc.OpVaults:
			return &helperipc.Response{Vaults: []helperipc.VaultInfo{{Name: "db", MiB: 2048, Mode: helperipc.VaultSealed}}}, nil
		case helperipc.OpDisks:
			return &helperipc.Response{}, nil
		case helperipc.OpGPUs:
			return &helperipc.Response{Cards: []helperipc.GPUCard{{Addr: "0000:01:00.0", ID: "10de:2484", State: helperipc.CardHost}}}, nil
		case helperipc.OpLimits:
			return &helperipc.Response{Limits: &helperipc.HostLimits{}}, nil
		case helperipc.OpNetwork:
			return &helperipc.Response{Net: []helperipc.VMNet{
				{Name: "web", Running: true, Routes: []helperipc.NetRoute{{To: "db", Port: 5432}}, HostPorts: []int{8080}},
				{Name: "db", Listen: []helperipc.NetListen{{Port: 5432, From: []string{"web"}}}},
			}}, nil
		case helperipc.OpSecretListTyped:
			s := helperipc.TypedSecretInfo{}
			s.Name, s.Sealed, s.Set, s.UsedBy = "api-key", true, now.Unix(), []string{"web"}
			return &helperipc.Response{TypedSecrets: []helperipc.TypedSecretInfo{s}}, nil
		}
		return nil, errors.New("unexpected request " + r.Op)
	}
	return app.ReportDeps{
		Be: be,
		Forwards: func() ([]app.ForwardRow, error) {
			rows := app.ParseForwardUnits("scuro-forward-web-80.service loaded active running x\n" +
				"scuro-forward-web-81.service loaded active running x\nscuro-forward-web-82.service loaded active running x\n")
			start := "{ argv[]=/usr/bin/scuro forward web 80 -listen 127.0.0.1:8080 -key-file /secret/path.key"
			rows[0].ReadExecStart(start + " ; ignore_errors=no }")
			rows[1].ReadExecStart(start + " -raw ; ignore_errors=no }")
			rows[2].ReadExecStart("") // systemd gave no answer
			return rows, nil
		},
		Firewall: func() (*firewall.Settings, error) { return &firewall.Settings{HostPorts: []int{8080}}, nil },
		Policies: func() ([]app.PolFile, []string) {
			return []app.PolFile{{Dir: "~/.config/scuro/policies", File: "bad.json", Problems: []string{"x"}}}, nil
		},
		Now: func() time.Time { return now },
	}
}

func TestReport(t *testing.T) {
	var out, errb bytes.Buffer
	if rc := report(nil, reportTestDeps(), &out, &errb); rc != 0 {
		t.Fatalf("rc=%d stderr=%s", rc, errb.String())
	}
	got := out.String()
	for _, want := range []string{
		"Scuro Report", "RESOURCE", "1 running, 1 stopped", "1 waiting", "1 usable, 1 not usable, 500.0 MiB",
		"1 encrypted", "1 with the host", "\nMachines\n", "\nSecrets\n", "api-key", "Not usable: signature does not verify",
		"\nHost Access\n", "Not valid",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("report lacks %q:\n%s", want, got)
		}
	}
	// Empty sections and key files stay out.
	for _, not := range []string{"\nDisks\n", "path.key"} {
		if strings.Contains(got, not) {
			t.Errorf("report has %q:\n%s", not, got)
		}
	}

	out.Reset()
	if rc := report([]string{"-summary"}, reportTestDeps(), &out, &errb); rc != 0 || strings.Contains(out.String(), "api-key") {
		t.Fatalf("rc=%d summary=%s", rc, out.String())
	}

	out.Reset()
	if rc := report([]string{"-json"}, reportTestDeps(), &out, &errb); rc != 0 {
		t.Fatalf("rc=%d", rc)
	}
	var doc reportDoc
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Summary) != 11 || len(doc.Machines) != 2 || len(doc.Routes) != 1 || len(doc.Secrets) != 1 || strings.Contains(out.String(), "path.key") {
		t.Fatalf("json: %s", out.String())
	}
	if f := doc.Forwards; len(f) != 3 || f[0].NeedsKey == nil || !*f[0].NeedsKey || f[1].NeedsKey == nil || *f[1].NeedsKey || f[2].NeedsKey != nil {
		t.Fatalf("the report is wrong on which forwards need a key:\n%s", out.String())
	}
	if doc.RequiredSecureChannelKeyExchange != "X25519MLKEM768" {
		t.Fatalf("wrong configured key exchange: %q", doc.RequiredSecureChannelKeyExchange)
	}
	for _, vm := range doc.Machines {
		want := ""
		if vm.Name == "web" {
			want = "X25519MLKEM768"
		}
		if vm.ChannelKeyExchange != want {
			t.Errorf("%s reported key exchange %q, want %q", vm.Name, vm.ChannelKeyExchange, want)
		}
	}

	if rc := report([]string{"extra"}, reportTestDeps(), &out, &errb); rc != 2 {
		t.Fatalf("rc=%d", rc)
	}
}

func TestReportDaemonDown(t *testing.T) {
	d := reportTestDeps()
	d.Be = func(helperipc.Request) (*helperipc.Response, error) { return nil, fs.ErrNotExist }
	var out, errb bytes.Buffer
	if rc := report(nil, d, &out, &errb); rc != 1 || !strings.Contains(errb.String(), "The daemon is not running") || out.Len() != 0 {
		t.Fatalf("rc=%d out=%q stderr=%q", rc, out.String(), errb.String())
	}
}

func TestReportPreservesVaultMetadataDiagnostics(t *testing.T) {
	deps := reportTestDeps()
	base := deps.Be
	records := []helperipc.VaultInfo{{Name: "broken", Error: "unreadable vault record"}}
	deps.Be = func(req helperipc.Request) (*helperipc.Response, error) {
		if req.Op == helperipc.OpVaults {
			return &helperipc.Response{Vaults: records}, nil
		}
		return base(req)
	}
	var out, errb bytes.Buffer
	if rc := report(nil, deps, &out, &errb); rc != 0 {
		t.Fatal(errb.String())
	}
	for _, want := range []string{"Capacity unknown, 1 unreadable", "Needs attention: unreadable vault record"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("missing %q in report:\n%s", want, out.String())
		}
	}
	for _, line := range strings.Split(out.String(), "\n") {
		if strings.Contains(line, "broken") && strings.Contains(line, "Encrypted") {
			t.Fatal("unreadable metadata was reported as encrypted")
		}
	}
	records = append(records, helperipc.VaultInfo{Name: "plain", MiB: 2048, Mode: helperipc.VaultPlain})
	out.Reset()
	if rc := report([]string{"-summary"}, deps, &out, &errb); rc != 0 {
		t.Fatal(errb.String())
	}
	if !strings.Contains(out.String(), "2.0 GiB known, 1 not encrypted, 1 unreadable") {
		t.Fatalf("mixed vault summary lost known capacity or diagnostics:\n%s", out.String())
	}

}

// The review's offboarding fixture: two owners, a remote route, no disks and
// failed GPU and secret lookups. Unread rows are not zeros, a remote route
// is not blocked, and an empty list is [].
func TestReportKeepsUnreadRemoteAndEmptyApart(t *testing.T) {
	d := reportTestDeps()
	base := d.Be
	me, other := 1005, 1000
	d.Be = func(r helperipc.Request) (*helperipc.Response, error) {
		switch r.Op {
		case helperipc.OpList:
			return &helperipc.Response{VMs: []helperipc.VMInfo{
				{Name: "web", Image: "base", State: helperipc.StateStopped, OwnerUID: &me},
				{Name: "theirs", Image: "base", State: helperipc.StateStopped, OwnerUID: &other},
			}}, nil
		case helperipc.OpNetwork:
			return &helperipc.Response{Net: []helperipc.VMNet{
				{Name: "web", Routes: []helperipc.NetRoute{{To: "db", Port: 5432}}, Remote: []helperipc.NetRemote{{VM: "api", Peer: "lab", Port: 443}}},
				{Name: "db", Listen: []helperipc.NetListen{{Port: 5432, From: []string{"web"}}}},
			}}, nil
		case helperipc.OpGPUs, helperipc.OpSecretListTyped:
			return nil, errors.New("lookup failed")
		}
		return base(r)
	}
	data, err := app.ReadReport(d)
	if err != nil {
		t.Fatal(err)
	}
	data.UID = me
	rows := map[string]app.ReportLine{}
	for _, l := range app.ReportSummary(data) {
		rows[l.Resource] = l
	}
	if l := rows["Machines"]; l.Count != 2 || l.Scope != app.ScopeHost || !strings.Contains(l.Detail, "1 own") || !l.Complete {
		t.Errorf("machines: %+v", l)
	}
	if l := rows["Routes"]; l.Detail != "1 waiting, 1 remote" || !l.Complete {
		t.Errorf("routes: %+v", l)
	}
	for _, res := range []string{"GPUs", "Secrets"} {
		if l := rows[res]; l.Complete || l.CountText() != "?" || l.Problem == "" {
			t.Errorf("%s: %+v", res, l)
		}
	}
	if l := rows["Disks"]; !l.Complete || l.CountText() != "0" {
		t.Errorf("disks: %+v", l)
	}
	out, err := json.Marshal(reportJSON(data, true))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"disks":[]`, `"gpus":[]`, `"schema_version":2`, `"complete":false`, `"problem":"lookup failed"`} {
		if !strings.Contains(string(out), want) {
			t.Errorf("JSON lacks %s:\n%s", want, out)
		}
	}
	sum, _ := json.Marshal(reportJSON(data, false))
	if strings.Contains(string(sum), `"disks"`) || !strings.Contains(string(sum), `"missing":[`) {
		t.Errorf("summary JSON: %s", sum)
	}
}

// A policy directory that cannot be read, or more files than the scan reads,
// leaves the policy count incomplete. Exactly the limit is complete.
func TestReportPolicyScanProblems(t *testing.T) {
	write := func(dir string, n int) {
		for i := range n {
			text := strings.Replace(`{"version":1,"name":"p","image":{"min_tier":"native"},"resources":{"vcpus":1,"memory_mib":256},"gpu":{"mode":"none"}}`, `"p"`, fmt.Sprintf(`"p%d"`, i), 1)
			os.WriteFile(filepath.Join(dir, fmt.Sprintf("p%d.json", i)), []byte(text), 0o644)
		}
	}
	full := t.TempDir()
	write(full, app.MaxPolicyFiles)
	if files, issues := app.ScanPolicyDirs([]string{full}); len(files) != app.MaxPolicyFiles || len(issues) != 0 {
		t.Errorf("exactly the limit: %d files, %v", len(files), issues)
	}
	more := t.TempDir()
	write(more, app.MaxPolicyFiles+1)
	if files, issues := app.ScanPolicyDirs([]string{more}); len(files) != app.MaxPolicyFiles || len(issues) != 1 {
		t.Errorf("past the limit: %d files, %v", len(files), issues)
	}
	file := filepath.Join(t.TempDir(), "plain")
	os.WriteFile(file, []byte("x"), 0o644)
	if _, issues := app.ScanPolicyDirs([]string{filepath.Join(file, "policies"), filepath.Join(full, "absent")}); len(issues) != 1 ||
		!strings.Contains(issues[0], "not a directory") {
		t.Errorf("a file in the path: %v", issues)
	}
	d := reportTestDeps()
	d.Policies = func() ([]app.PolFile, []string) { return app.ScanPolicyDirs([]string{filepath.Join(file, "policies")}) }
	data, err := app.ReadReport(d)
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range app.ReportSummary(data) {
		if l.Resource == "Policies" && (l.Complete || l.CountText() != "?" || !strings.Contains(l.Problem, "not a directory")) {
			t.Errorf("policies: %+v", l)
		}
	}
	if !strings.Contains(strings.Join(data.Missing, "\n"), "Policies") {
		t.Errorf("missing: %q", data.Missing)
	}
}

// One policy file that cannot be read makes the inventory incomplete, and the
// file keeps its own reason. A file that was read but is not valid is only a
// validation problem. A link that the command line follows is counted.
func TestReportPolicyFileProblems(t *testing.T) {
	good := `{"version":1,"name":"web","image":{"min_tier":"native"},"resources":{"vcpus":1,"memory_mib":256},"gpu":{"mode":"none"}}`
	summary := func(dir string) (app.PolFile, app.ReportLine, []string) {
		t.Helper()
		d := reportTestDeps()
		d.Policies = func() ([]app.PolFile, []string) { return app.ScanPolicyDirs([]string{dir}) }
		data, err := app.ReadReport(d)
		if err != nil {
			t.Fatal(err)
		}
		var f app.PolFile
		if len(data.Policies) == 1 {
			f = data.Policies[0]
		}
		for _, l := range app.ReportSummary(data) {
			if l.Resource == "Policies" {
				return f, l, data.Missing
			}
		}
		t.Fatal("no Policies line")
		return f, app.ReportLine{}, nil
	}

	invalid := t.TempDir()
	os.WriteFile(filepath.Join(invalid, "db.json"), []byte(`{"version":1,"nmae":"db"}`), 0o644)
	if f, l, missing := summary(invalid); !l.Complete || l.Detail != "1 not valid" || f.Unread != "" || len(f.Problems) == 0 || len(missing) != 0 {
		t.Errorf("invalid: %+v %+v %q", f, l, missing)
	}

	unreadable := t.TempDir()
	os.WriteFile(filepath.Join(unreadable, "db.json"), []byte(good), 0o644)
	read := app.ReadPolicyFile
	defer func() { app.ReadPolicyFile = read }()
	app.ReadPolicyFile = func(path string) ([]byte, error) {
		return nil, &fs.PathError{Op: "open", Path: path, Err: syscall.EACCES}
	}
	f, l, missing := summary(unreadable)
	if l.Complete || !strings.Contains(l.Problem, "db.json: permission denied") ||
		!strings.Contains(strings.Join(missing, "\n"), "Cannot read the policy file") {
		t.Errorf("unreadable: %+v %q", l, missing)
	}
	if f.Unread != "permission denied" || len(f.Problems) != 1 || f.Problems[0] != "Cannot read the file: permission denied" {
		t.Errorf("unreadable file: %+v", f)
	}
	app.ReadPolicyFile = read

	elsewhere := t.TempDir()
	os.WriteFile(filepath.Join(elsewhere, "web.json"), []byte(good), 0o644)
	linked := t.TempDir()
	os.Symlink(filepath.Join(elsewhere, "web.json"), filepath.Join(linked, "web.json"))
	if f, l, missing := summary(linked); !l.Complete || l.Count != 1 || f.Pol == nil || len(missing) != 0 {
		t.Errorf("linked: %+v %+v %q", f, l, missing)
	}
	if p, err := app.FindPolicy("web", []string{linked}); err != nil || p != filepath.Join(linked, "web.json") {
		t.Errorf("the command line finds %q, %v", p, err)
	}
}

// Routes are the host's when the rules of every machine were shown (root),
// else the user's own. Host Access then mixes the host firewall with them.
func TestReportNetworkScopeFollowsWhatWasShown(t *testing.T) {
	r := &app.ReportData{
		UID: 1000,
		VMs: []helperipc.VMInfo{{Name: "web"}, {Name: "theirs"}},
		Net: []helperipc.VMNet{{Name: "web"}},
	}
	if routes, host := app.NetScope(r); routes != app.ScopeOwn || host != app.ScopeMixed {
		t.Errorf("own rules: %s %s", routes, host)
	}
	r.Net = append(r.Net, helperipc.VMNet{Name: "theirs"})
	if routes, host := app.NetScope(r); routes != app.ScopeHost || host != app.ScopeHost {
		t.Errorf("every rule: %s %s", routes, host)
	}
	// No machines on the host: no rule is hidden, for root or another user.
	for _, uid := range []int{0, 1000} {
		if routes, host := app.NetScope(&app.ReportData{UID: uid}); routes != app.ScopeHost || host != app.ScopeHost {
			t.Errorf("empty host, uid %d: %s %s", uid, routes, host)
		}
	}
	// Root sees every rule, even of a VM that has none.
	r = &app.ReportData{UID: 0, VMs: []helperipc.VMInfo{{Name: "web"}}}
	if routes, _ := app.NetScope(r); routes != app.ScopeHost {
		t.Errorf("root: %s", routes)
	}
}
