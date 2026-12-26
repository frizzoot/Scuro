package dashboard

import (
	"errors"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"scuro/internal/app"
	"scuro/internal/buildinfo"
	"scuro/internal/helperipc"
)

func listResult(all bool, vms ...helperipc.VMInfo) dashResult {
	return dashResult{act: app.DashAction{Req: helperipc.Request{Op: helperipc.OpList, All: all}}, resp: &helperipc.Response{VMs: vms}}
}

func records(m *dashModel, kind int) []message {
	return keep(m.msgs, func(r message) bool { return r.kind == kind })
}

// Changes are recorded from the lists the daemon sends, once each, never
// from a filter or from a VM a read of running VMs leaves out.
func TestActivityRecordsObservedChanges(t *testing.T) {
	m := testModel()
	web := helperipc.VMInfo{Name: "web", Label: "Web", State: helperipc.StateRunning}
	db := helperipc.VMInfo{Name: "db", State: helperipc.StateRunning}
	m.result(listResult(true, web, db))
	if len(m.msgs) != 0 {
		t.Fatalf("the first read is a baseline: %+v", m.msgs)
	}
	web.State = helperipc.StatePaused
	m.result(listResult(true, web, db))
	got := records(m, recChange)
	if len(got) != 1 || got[0].result != resObserved || got[0].target != "Web (web)" || got[0].text != "Running → Paused" {
		t.Fatalf("observed: %+v", got)
	}
	// A filter, a running-only read without db, and the same list again add nothing.
	m.filter = "web"
	m.setVMs(m.allVMs)
	m.result(listResult(false, web))
	m.result(listResult(true, web, db))
	if n := len(records(m, recChange)); n != 1 {
		t.Fatalf("%d changes: %+v", n, m.msgs)
	}
	// db stopped while only running VMs were read: seen when all are read.
	db.State = helperipc.StateStopped
	m.result(listResult(false, web))
	m.result(listResult(true, web, db))
	if got := records(m, recChange); len(got) != 2 || got[1].text != "Running → Stopped" {
		t.Fatalf("after a running-only read: %+v", got)
	}
}

// A finished action is one record with its result and target; a repeat
// straight after itself is counted, not listed again.
func TestActivityRecordsActions(t *testing.T) {
	m := testModel()
	m.result(listResult(true, helperipc.VMInfo{Name: "web", Label: "Web", State: helperipc.StateRunning}))
	stop := app.DashAction{Req: helperipc.Request{Op: helperipc.OpStop, Name: "web"}, Done: "Stopped Web"}
	m.result(dashResult{act: stop, resp: &helperipc.Response{}})
	m.result(dashResult{act: stop, resp: &helperipc.Response{Error: "the VM is not running"}})
	m.result(dashResult{act: stop, resp: &helperipc.Response{Error: "the VM is not running"}})
	got := records(m, recAction)
	if len(got) != 2 || got[0].result != resCompleted || got[0].target != "Web (web)" || got[1].result != resFailed || got[1].n != 2 {
		t.Fatalf("actions: %+v", got)
	}
	m.say("Cancelled", false)
	if r := m.msgs[len(m.msgs)-1]; r.kind != recMessage || r.result != resMessage {
		t.Fatalf("a message: %+v", r)
	}
	// f: Problems shows the failed stop only; Messages the message.
	press(m, "m")
	m.actView = actProblems
	if l := m.actList(); len(l) != 1 || l[0].result != resFailed || !strings.Contains(plainScreen(m), "×2") {
		t.Fatalf("problems: %+v\n%s", l, plainScreen(m))
	}
	m.actView = actMessages
	if l := m.actList(); len(l) != 1 || l[0].text != "Cancelled" {
		t.Fatalf("messages: %+v", l)
	}
}

// Save and Start keeps each step's outcome: a project that refuses the VM
// after the save is Partial, the start Skipped, and the page shows why.
func TestActivitySaveAndStartReceipt(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	path, err := app.CreateEmptyProject("lab")
	if err != nil {
		t.Fatal(err)
	}
	d := &newVMDaemon{t: t, noJoin: true}
	a := newVMAction(t, "cache", true)
	a.Project = path
	m := testModel()
	r := runNewVM(d.be, a)
	want := []recStep{{"Save VM", resCompleted, ""}, {"Join Project", resFailed, ""}, {"Start VM", resSkipped, ""}}
	if len(r.steps) != 3 {
		t.Fatalf("steps: %+v", r.steps)
	}
	for i, s := range r.steps {
		if s.name != want[i].name || s.result != want[i].result {
			t.Fatalf("step %d: %+v", i, s)
		}
	}
	m.result(r)
	rec := records(m, recAction)
	if len(rec) != 1 || rec[0].result != resPartial || rec[0].target != "cache" || rec[0].vm != "cache" {
		t.Fatalf("record: %+v", rec)
	}
	press(m, "m")
	m.status = "" // a long message takes the lines above the bottom line
	got := plainScreen(m)
	if !strings.Contains(got, "Partial") || !strings.Contains(got, "Save VM: Completed · Join Project: Failed · Start VM: Skipped") {
		t.Fatalf("list:\n%s", got)
	}
	press(m, "\r")
	got = plainScreen(m)
	for _, w := range []string{"Steps", "Join Project", "Failed", "Skipped", "Result", "Partial"} {
		if !strings.Contains(got, w) {
			t.Errorf("page lacks %q:\n%s", w, got)
		}
	}
	press(m, "\x1b")
	if m.mode != modeMessages || m.actDetail != 0 {
		t.Fatalf("Esc on the page: %v %d", m.mode, m.actDetail)
	}
	// A start whose outcome is lost is Unknown, never Completed or Failed.
	steps := []recStep{{"Save VM", resCompleted, ""}, {"Start VM", resUnknown, ""}}
	if stepsResult(steps) != resUnknown || stepsResult(steps[:1]) != resCompleted ||
		stepsResult([]recStep{{"Save VM", resSkipped, ""}, {"Join Project", resFailed, ""}}) != resFailed {
		t.Fatal("stepsResult")
	}
}

// Attention items that appear or clear between two reports are recorded,
// and a refresh that fails then works again.
func TestActivityRecordsFindings(t *testing.T) {
	m := homeModel(t)
	base := len(m.msgs)
	r := *m.rep
	r.Images = []helperipc.ImageInfo{{Name: "base"}, {Name: "old"}} // old verifies now
	m.result(dashResult{act: *reportAction(), resp: &helperipc.Response{}, rep: &r})
	got := m.msgs[base:]
	if len(got) != 1 || got[0].result != resCleared || got[0].target != "Image old" || got[0].was != "Signature does not verify" {
		t.Fatalf("cleared: %+v", got)
	}
	m.result(dashResult{act: *reportAction(), err: errors.New("daemon is down")})
	m.result(dashResult{act: *reportAction(), err: errors.New("daemon is down")})
	r2 := r
	m.result(dashResult{act: *reportAction(), resp: &helperipc.Response{}, rep: &r2})
	got = m.msgs[base+1:]
	if len(got) != 2 || got[0].result != resFailed || got[0].n != 2 || got[1].result != resCleared || got[1].text != "Reading resumed" {
		t.Fatalf("refresh: %+v", got)
	}
	// Project selection: the image record belongs to app (web uses base,
	// and so old's users) only when the VM is a member.
	m.setScope(homeScope{"/p/app/scuro.json", "app"})
	for _, rec := range m.actList() {
		if rec.kind == recMessage {
			t.Errorf("a plain message in a project: %+v", rec)
		}
	}
}

// The same VM restarted (same definition, a new instance) is still the VM of
// the entry: Enter opens it on Machines, selected.
func TestActivityOpensTheSameVMAfterARestart(t *testing.T) {
	m := testModel()
	m.result(listResult(true, helperipc.VMInfo{Name: "db", State: helperipc.StateRunning, Definition: "d", Instance: "0"},
		helperipc.VMInfo{Name: "web", State: helperipc.StateRunning, Definition: "a", Instance: "1"}))
	m.result(dashResult{act: app.DashAction{Req: helperipc.Request{Op: helperipc.OpStop, Name: "web"}, Done: "Stopped web"}, resp: &helperipc.Response{}})
	m.result(listResult(true, helperipc.VMInfo{Name: "db", State: helperipc.StateRunning, Definition: "d", Instance: "0"},
		helperipc.VMInfo{Name: "web", State: helperipc.StateRunning, Definition: "a", Instance: "2"}))
	press(m, "m")
	m.actFollow, m.actSelID = false, records(m, recAction)[0].id
	press(m, "\r\r")
	if v, ok := m.selected(); m.mode != modeList || !ok || v.Name != "web" {
		t.Fatalf("not opened: mode %v %+v", m.mode, v)
	}
	// An observed change between two definitions is not recorded either.
	n := len(m.msgs)
	m.result(listResult(true, helperipc.VMInfo{Name: "web", State: helperipc.StateStopped, Definition: "b"}))
	if len(m.msgs) != n {
		t.Fatalf("a replacement recorded as a change: %+v", m.msgs[n:])
	}
}

// What the daemon answered decides the outcome: a refusal and a request
// never sent fail; a request sent with no answer is Unknown, with a word to
// check before trying again.
func TestActivityOutcomeOfAStop(t *testing.T) {
	stop := app.DashAction{Req: helperipc.Request{Op: helperipc.OpStop, Name: "web"}, Done: "Stopped web"}
	dial := &net.OpError{Op: "dial", Net: "unix", Err: errors.New("connection refused")}
	cases := []struct {
		name string
		r    dashResult
		want string
		text string
	}{
		{"refused", dashResult{act: stop, resp: &helperipc.Response{Error: "the VM is not running"}}, resFailed, "not running"},
		{"never sent", dashResult{act: stop, err: dial}, resFailed, "Cannot reach the daemon"},
		{"reply lost", dashResult{act: stop, err: errors.New("read: connection reset by peer")}, resUnknown, "Check Machines before trying again"},
		{"local check", dashResult{act: app.DashAction{Local: true, Req: helperipc.Request{Op: opImagePrune}}, err: errors.New("no image")}, resFailed, "No image"},
	}
	for _, c := range cases {
		m := testModel()
		m.result(listResult(true, helperipc.VMInfo{Name: "web", State: helperipc.StateRunning}))
		m.result(c.r)
		r := m.msgs[len(m.msgs)-1]
		if r.result != c.want || !strings.Contains(r.text, c.text) {
			t.Errorf("%s: %s %q", c.name, r.result, r.text)
		}
	}
}

// A check that ran and passed clears a finding once; a refresh that cannot
// check keeps it.
func TestActivityClearsOnlyARealRecovery(t *testing.T) {
	m := testModel()
	report := func(health, status string) {
		m.result(dashResult{act: *reportAction(), resp: &helperipc.Response{}, rep: &app.ReportData{At: time.Now(),
			VMs:    []helperipc.VMInfo{{Name: "web", State: helperipc.StateRunning, Health: health}},
			Builds: []buildinfo.Component{{Component: "helper", Status: status}}}})
	}
	cleared := func() int { return len(keep(m.msgs, func(r message) bool { return r.result == resCleared })) }
	report("unhealthy", "different")
	report(helperipc.HealthStarting, buildinfo.Unknown)
	if n := cleared(); n != 0 {
		t.Fatalf("cleared without a check: %d", n)
	}
	var unchecked []string
	for _, f := range m.findings() {
		if f.unchecked != "" {
			unchecked = append(unchecked, f.unchecked)
		}
	}
	if strings.Join(unchecked, ",") != "Awaiting health result,Comparison unavailable" {
		t.Fatalf("pending findings: %v", unchecked)
	}
	report(helperipc.HealthOK, "matching")
	report(helperipc.HealthOK, "matching")
	left := keep(m.findings(), func(f finding) bool { return f.rule != "protection" })
	if n := cleared(); n != 2 || len(left) != 0 {
		t.Fatalf("recovery: %d cleared, %+v", n, left)
	}
	// A VM that stops is no longer checked: not a pass.
	report("unhealthy", "matching")
	m.result(dashResult{act: *reportAction(), resp: &helperipc.Response{}, rep: &app.ReportData{At: time.Now(),
		VMs: []helperipc.VMInfo{{Name: "web", State: helperipc.StateStopped}}}})
	if r := m.msgs[len(m.msgs)-1]; r.result != resObserved || r.text != "No longer checked: Not running" {
		t.Fatalf("stopped: %+v", r)
	}
}

// The project an action named keeps its record across a rename, and lets
// it go when deleted here, so a project made later at the same path does not
// take it over.
func TestActivityFollowsProjectRenameAndDelete(t *testing.T) {
	m := homeModel(t)
	m.record(message{kind: recAction, result: resCompleted, target: "web", text: "Saved", projects: []string{"/p/app/scuro.json"}})
	m.renameRecords("/p/app/scuro.json", "/p/main/scuro.json")
	m.setScope(homeScope{"/p/main/scuro.json", "main"})
	if len(m.actList()) != 1 {
		t.Fatal("record lost on rename")
	}
	m.detachRecords("/p/main/scuro.json")
	if len(m.actList()) != 0 {
		t.Fatal("record kept by a deleted project")
	}
	m.setScope(homeScope{})
	if len(m.actList()) != 1 {
		t.Fatal("record gone from All")
	}
}

// An Activity record opens the VM definition it was about, not a
// replacement saved later under the same name.
func TestActivityIdentity(t *testing.T) {
	m := testModel()
	old := helperipc.VMInfo{Name: "web", Label: "Original", State: helperipc.StateRunning, Definition: "a", Instance: "1"}
	m.result(listResult(true, old))
	stop := app.DashAction{Req: helperipc.Request{Op: helperipc.OpStop, Name: "web"}, Done: "Stopped Original"}
	m.result(dashResult{act: stop, resp: &helperipc.Response{}})
	m.result(listResult(true))
	replacement := helperipc.VMInfo{Name: "web", Label: "Replacement", State: helperipc.StateRunning, Definition: "b", Instance: "2"}
	m.result(listResult(true, replacement))
	press(m, "m\r\r")
	if v, ok := m.selected(); m.mode == modeList && ok && v.Definition == "b" {
		t.Error("history opened the replacement definition")
	}
}

func TestActivityActionKind(t *testing.T) {
	m := testModel()
	m.result(listResult(true, helperipc.VMInfo{Name: "web", State: helperipc.StateRunning}))
	m.result(dashResult{act: app.DashAction{Req: helperipc.Request{Op: helperipc.OpSecretSetTyped, Name: "web"}, Done: "Saved the secret web"}, resp: &helperipc.Response{}})
	if r := m.msgs[len(m.msgs)-1]; r.vm != "" || strings.Contains(r.text, "web") {
		t.Errorf("secret metadata retained or linked to VM %q", r.vm)
	}
	m.result(dashResult{act: app.DashAction{Req: helperipc.Request{Op: helperipc.OpClone, Name: "web", NewName: "copy"}, Done: "Cloned VM (copy)"}, resp: &helperipc.Response{VMs: []helperipc.VMInfo{{Name: "copy"}}}})
	if r := m.msgs[len(m.msgs)-1]; r.vm != "copy" {
		t.Errorf("clone opened %q, want copy", r.vm)
	}
}

func TestActivityUnknownCommit(t *testing.T) {
	for _, reuse := range []bool{false, true} {
		m := testModel()
		d := &newVMDaemon{t: t}
		fake := func(q helperipc.Request) (*helperipc.Response, error) {
			_, _ = d.be(q)
			return nil, errors.New("reply lost after dispatch")
		}
		a := newVMAction(t, "cache", true)
		a.Req.ReuseVault = reuse
		m.result(runNewVM(fake, a))
		if d.saved["cache"] == "" {
			t.Fatal("fixture did not save")
		}
		if r := m.msgs[0]; r.result != resUnknown {
			t.Errorf("reuse=%v, committed with reply lost, reported %s", reuse, r.result)
		}
	}
}

func TestActivityJoinHistory(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	for i, noJoin := range []bool{true, false} {
		name := fmt.Sprintf("lab%d", i)
		path, err := app.CreateEmptyProject(name)
		if err != nil {
			t.Fatal(err)
		}
		m := testModel()
		m.homeIndex = []app.ProjectResult{{Name: name, Path: path}}
		m.homeIndexRead = true
		a := newVMAction(t, "cache", true)
		a.Project = path
		d := &newVMDaemon{t: t, noJoin: noJoin}
		m.result(runNewVM(d.be, a))
		if len(m.msgs) == 0 {
			t.Fatal("no record")
		}
		m.setScope(homeScope{path, name})
		if len(m.actList()) == 0 {
			t.Errorf("explicit project omitted, join failed=%v", noJoin)
		}
	}
}

func TestActivityRecordSelection(t *testing.T) {
	m := testModel()
	press(m, "m")
	for i := 0; i < maxMessages; i++ {
		m.say(fmt.Sprintf("notice %d", i), false)
	}
	press(m, "k")
	a, _ := m.actSelected()
	m.say("new message", false)
	b, _ := m.actSelected()
	if a.id != b.id {
		t.Errorf("reading %s, shifted to %s", a.text, b.text)
	}
}

func TestActivityStepPage(t *testing.T) {
	m := testModel()
	m.w, m.h = 60, 16
	m.record(message{kind: recAction, target: "cache", result: resPartial, text: "The VM was saved. The project could not be updated. It was not started.", steps: []recStep{{"Save VM", resCompleted, ""}, {"Join Project", resFailed, "The saved VMs could not be read. The VM is saved without a project."}, {"Start VM", resSkipped, ""}}})
	press(m, "m\r")
	press(m, "\x1b[6~")
	if !strings.Contains(plainScreen(m), "Skipped") {
		t.Error("last step unreachable after Page Down")
	}
}
