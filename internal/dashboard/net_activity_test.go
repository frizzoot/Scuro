package dashboard

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"scuro/internal/app"
	"scuro/internal/helperipc"
	"scuro/internal/router"
)

// activityModel shows Network Activity of web, as a daemon answered.
func activityModel(t *testing.T) *dashModel {
	t.Helper()
	m := detailModel()
	at := func(s int64) time.Time { return time.Unix(s, 0) }
	m.info.Denied = append(m.info.Denied, helperipc.DeniedInfo{At: 99995, Kind: "egress", Dest: "new.example:443", Reason: "Not allowed by the policy"})
	for i := range m.info.Denied {
		if m.info.Denied[i].Kind == "" {
			m.info.Denied[i].Kind = "egress"
			if strings.HasPrefix(m.info.Denied[i].Reason, "Route") {
				m.info.Denied[i].Kind = "route"
			}
		}
	}
	a := &helperipc.NetActivity{Instance: "boot-1", Seq: 40, Dropped: 1,
		Events: helperipc.NetActivityEvents{TooManyStreams: 2, Malformed: 3},
		Entries: []helperipc.NetActivityRow{
			{Host: "new.example", Port: 443, Kind: "refused", Code: "no_rule", Count: 7, LastSeen: at(99995), LastSeq: 40, CanAllowRead: true},
			{Host: "api.example.com", Port: 443, Kind: "opened", Code: "opened", Count: 12, LastSeen: at(99994), LastSeq: 39},
			{Host: "api.example.com", Port: 443, Kind: "failed", Code: "site_tls_failed", Count: 1, LastSeen: at(99993), LastSeq: 38},
			{Host: "", Port: 80, Kind: "refused", Code: "name_not_allowed", Count: 1, LastSeen: at(99992), LastSeq: 37},
			{Host: "later.example", Port: 443, Kind: "refused", Code: "from_the_future", Count: 1, LastSeen: at(99991), LastSeq: 36},
		}}
	act := m.gotoSection(screenNetwork, sectionIndex(screenNetwork, "net-activity"))
	m.result(dashResult{act: *act, resp: &helperipc.Response{}, det: vmDetails{
		info: map[string]*helperipc.VMDetail{"web": m.info}, net: map[string]*helperipc.NetActivity{"web": a}}})
	return m
}

func TestNetActivityRows(t *testing.T) {
	m := activityModel(t)
	var got []string
	for _, r := range m.netRows() {
		got = append(got, r.dest+" "+r.result+" "+r.reason)
	}
	want := []string{
		"new.example:443 Blocked No rule for this destination",
		"api.example.com:443 Allowed ",
		"api.example.com:443 Failed TLS failed between Scuro and the site",
		"Invalid name, port 80 Blocked Name not allowed",
		"later.example:443 Blocked from_the_future",
		"cache:6379 Blocked Route not allowed",
		"db:5432 Blocked Route not allowed",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("rows:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if m.sectionCount() != "5 Blocked · 1 Failed · 1 Allowed" {
		t.Errorf("count %q", m.sectionCount())
	}
	out := plainRender(m)
	for _, want := range []string{"Too many open streams 2 · Malformed request 3", "1 older row was removed", "No rule of the policy names new.example."} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q:\n%s", want, out)
		}
	}
	press(m, "f")
	press(m, "\x1b[B\r") // Blocked and Failed
	if m.sectionCount() != "5 Blocked · 1 Failed" {
		t.Errorf("filtered count %q", m.sectionCount())
	}
	// A read that puts a newer row on top keeps the selected one.
	press(m, "f")
	press(m, "\r") // All Activity
	press(m, "\x1b[B")
	a := *m.netAct["web"]
	a.Entries = append([]helperipc.NetActivityRow{{Host: "top.example", Port: 443, Kind: "opened", Code: "opened", Count: 1, LastSeen: time.Unix(99999, 0), LastSeq: 41}}, a.Entries...)
	m.result(dashResult{act: *m.viewAction(viewNetActivity), resp: &helperipc.Response{}, det: vmDetails{info: m.details, net: map[string]*helperipc.NetActivity{"web": &a}}})
	if r := m.netRows()[m.viewSel[viewNetActivity]]; r.dest != "api.example.com:443" || r.result != "Allowed" {
		t.Errorf("the selection moved to %+v", r)
	}
}

// Connections that were blocked before their destination was checked show
// without any row, and every size of terminal keeps its lines.
func TestNetActivityEventsWithoutRows(t *testing.T) {
	m := activityModel(t)
	m.info.Denied = nil
	m.netAct["web"].Entries = nil
	if out := plainRender(m); !strings.Contains(out, "Too many open streams 2") || !strings.Contains(out, "No network activity seen") {
		t.Errorf("events:\n%s", out)
	}
	m = activityModel(t)
	for w := 20; w < 140; w += 7 {
		for room := 1; room < 30; room++ {
			if n := len(m.netActivityScreen(w, room)); n > room {
				t.Fatalf("%d lines in %dx%d", n, w, room)
			}
		}
	}
}

func TestReadDetailsNetActivity(t *testing.T) {
	be := func(answer func() (*helperipc.Response, error)) app.Backend {
		return func(req helperipc.Request) (*helperipc.Response, error) {
			switch req.Op {
			case helperipc.OpList:
				return &helperipc.Response{VMs: []helperipc.VMInfo{{Name: "web", State: helperipc.StateRunning}, {Name: "off", State: helperipc.StateStopped}}}, nil
			case helperipc.OpInfo:
				return &helperipc.Response{Info: &helperipc.VMDetail{}}, nil
			}
			return answer()
		}
	}
	d, err := readDetails(be(func() (*helperipc.Response, error) {
		return &helperipc.Response{NetActivity: &helperipc.NetActivity{}}, nil
	}), true)
	if err != nil || len(d.net) != 1 || len(d.info) != 1 || d.missing != 0 || d.old {
		t.Errorf("read: %+v %v", d, err)
	}
	d, _ = readDetails(be(func() (*helperipc.Response, error) {
		return &helperipc.Response{Error: `unknown op "net-activity"`}, nil
	}), true)
	if !d.old || d.missing != 0 || len(d.info) != 1 {
		t.Errorf("an older daemon: %+v", d)
	}
	d, _ = readDetails(be(func() (*helperipc.Response, error) { return nil, errors.New("gone") }), true)
	if d.old || d.missing != 1 {
		t.Errorf("a failed read: %+v", d)
	}
}

// Every code of a site has an explanation, or none needed.
func TestExplainSiteCodes(t *testing.T) {
	d := &helperipc.VMDetail{Egress: []string{"a.example:443 (read-only)"}}
	for _, c := range router.SiteCauses() {
		if explainSite(c, "a.example", 443, d) == "" {
			t.Errorf("%s has no explanation", c)
		}
	}
}

func TestAllowReadOnly(t *testing.T) {
	m := activityModel(t)
	labels := func() string {
		var out []string
		for _, it := range m.menu.items {
			out = append(out, it.label)
		}
		return strings.Join(out, ",")
	}
	// Read-only mode and a row the daemon cannot allow do not offer it.
	m.readOnly = true
	press(m, "\r")
	if strings.Contains(labels(), "Allow") {
		t.Errorf("read-only: %s", labels())
	}
	press(m, "\x1b")
	m.readOnly = false
	m.viewSel[viewNetActivity] = 1
	press(m, "\r")
	if strings.Contains(labels(), "Allow Read-Only") {
		t.Errorf("an allowed site: %s", labels())
	}
	press(m, "\x1b")
	m.viewSel[viewNetActivity] = 0
	preview := func() *app.DashAction {
		t.Helper()
		press(m, "\r")
		if m.menu.items[m.menu.sel].label != "Back" || m.menu.items[1].label != "Allow Read-Only" {
			t.Fatalf("details: %s", labels())
		}
		plainRender(m) // every line is shown before a choice counts
		a := press(m, "\x1b[B\r")
		if a == nil || a.Req.Op != helperipc.OpAllowRead || !a.Req.DryRun || a.Req.AllowRead != "new.example:443" || a.Req.ExpectedInstance != "boot-1" || a.Req.ApplyBase != "" {
			t.Fatalf("preview: %+v, %q", a, m.status)
		}
		return a
	}
	rule := []string{"+ egress to new.example:443 (read-only)"}
	reply := func(a helperipc.ApplyResult) *helperipc.Response { return &helperipc.Response{Apply: &a} }
	review := helperipc.ApplyResult{Live: true, Base: "b1", Changes: rule, SavedDiffers: true, SavedChanges: append([]string{}, rule...)}
	a := preview()
	m.result(dashResult{act: *a, resp: reply(review)})
	if m.mode != modeMenu || labels() != "Back,Allow Read-Only" || m.menu.sel != 0 {
		t.Fatalf("review: %v %s", m.mode, labels())
	}
	info := strings.Join(m.menu.info, "\n")
	if !strings.Contains(info, "Allow read-only access to new.example:443 now and on future starts?") || strings.Count(info, rule[0]) != 1 {
		t.Errorf("review:\n%s", info)
	}
	// Back returns one step to Network Activity Details (and Esc returns to the list).
	if got := press(m, "\r"); got != nil || m.mode != modeMenu || m.menu.title != "Network Activity Details" {
		t.Fatalf("Back: %+v mode=%v title=%q", got, m.mode, m.menu.title)
	}
	press(m, "\x1b")
	if m.mode != modeView {
		t.Fatalf("Esc from details: %v", m.mode)
	}
	// If the VM restarted before Back, return to the list with an explanation.
	a = preview()
	m.result(dashResult{act: *a, resp: reply(review)})
	m.netAct["web"].Instance = "boot-2"
	if got := press(m, "\r"); got != nil || m.mode != modeView || !strings.Contains(m.status, "no longer in the list") {
		t.Fatalf("Back after restart: %+v mode=%v status=%q", got, m.mode, m.status)
	}
	m.netAct["web"].Instance = "boot-1"
	a = preview()
	m.result(dashResult{act: *a, resp: reply(review)})
	plainRender(m) // every line is shown before a choice counts
	c := press(m, "\x1b[B\r")
	if c == nil || c.Req.DryRun || c.Req.ApplyBase != "b1" || c.Req.ExpectedInstance != "boot-1" || c.Req.AllowRead != "new.example:443" {
		t.Fatalf("change: %+v", c)
	}
	failed := review
	failed.SaveFailed, failed.SavedChanges = true, nil
	next := m.result(dashResult{act: *c, resp: reply(failed)})
	if !strings.HasPrefix(m.status, "Partial: ") || m.statusRole != roleWarn || next == nil || next.Req.Op != opPolicyScan {
		t.Errorf("partial: %q %+v", m.status, next)
	}
	if next = m.result(dashResult{act: *next, resp: &helperipc.Response{}}); next == nil || next.Req.Op != opDetails {
		t.Errorf("the list is not read again: %+v", next)
	}
	// Only the saved policy lacks the rule now.
	a = preview()
	m.result(dashResult{act: *a, resp: reply(helperipc.ApplyResult{Live: true, Base: "b2", SavedDiffers: true, SavedChanges: rule})})
	if labels() != "Back,Save for Next Start" {
		t.Fatalf("save only: %s", labels())
	}
	plainRender(m) // every line is shown before a choice counts
	c = press(m, "\x1b[B\r")
	m.result(dashResult{act: *c, resp: reply(helperipc.ApplyResult{Live: true, SavedChanges: rule})})
	if !strings.HasPrefix(m.status, "Saved read-only access") || len(m.polPending) != 0 {
		t.Errorf("saved: %q %v", m.status, m.polPending)
	}
	// An answer that comes after the person went elsewhere, or after a newer
	// request, opens nothing.
	a = preview()
	m.busy = ""
	m.gotoSection(screenAccess, sectionIndex(screenAccess, "Secrets"))
	m.result(dashResult{act: *a, resp: reply(review)})
	if m.mode == modeMenu {
		t.Error("a late preview took the screen")
	}
	m.gotoSection(screenNetwork, sectionIndex(screenNetwork, "net-activity"))
	old := preview()
	m.busy = ""
	preview()
	m.result(dashResult{act: *old, resp: reply(review)})
	if m.mode == modeMenu {
		t.Error("the answer to an older request opened a review")
	}
	// A refusal of the daemon is shown.
	a = preview0(m)
	m.result(dashResult{act: *a, resp: &helperipc.Response{Error: "web has stopped, restarted or was replaced"}})
	if m.mode != modeView || !m.statusE || !strings.Contains(m.status, "was replaced") {
		t.Errorf("refused: %v %q", m.mode, m.status)
	}
}

func preview0(m *dashModel) *app.DashAction {
	m.busy = ""
	return m.allowReadPreview(m.netRows()[0])
}

// Filters compose (VM + Destination + Blocked and Failed), and x clears them.
func TestNetFiltersComposeAndClear(t *testing.T) {
	m := detailModel()
	m.details = map[string]*helperipc.VMDetail{"web": m.info}
	m.gotoSection(screenNetwork, sectionIndex(screenNetwork, "net-activity"))
	plainRender(m)
	press(m, "f")
	press(m, "\x1b[B\x1b[B\r") // Only This VM
	if m.actVM == "" || m.actDest != "" {
		t.Fatalf("VM: %q %q", m.actVM, m.actDest)
	}
	press(m, "f")
	press(m, "\x1b[B\r") // Blocked and Failed (composes with VM)
	if m.actVM == "" || !m.actStopped {
		t.Fatalf("composed VM + stopped: %q %v", m.actVM, m.actStopped)
	}
	if note := m.netFilterNote(); !strings.Contains(note, "VM: web") || !strings.Contains(note, "Blocked & Failed") {
		t.Fatalf("filter note = %q", note)
	}
	press(m, "x") // Clear all filters
	if m.actVM != "" || m.actDest != "" || m.actStopped {
		t.Fatalf("x did not clear filters: %q %q %v", m.actVM, m.actDest, m.actStopped)
	}
}

// Details › Reach jumps to Network Activity filtered to that VM, and Esc unwinds cleanly.
func TestReachToNetActivityAndBack(t *testing.T) {
	m := detailModel()
	m.loaded = true
	m.allVMs[0].Definition, m.allVMs[0].Instance = "def-1", "inst-1"
	m.setVMs(m.allVMs)
	m.actStopped = true // prior filter should be restored on Esc
	m.openInfo()
	m.infoSec = detReach
	m.infoTop = 3
	a := press(m, "A")
	if a == nil || a.Req.Op != opDetails || m.mode != modeView || m.viewSec != viewNetActivity || m.actVM != "web" || m.actStopped {
		t.Fatalf("A from Reach: act=%+v mode=%v sec=%v actVM=%q actStopped=%v", a, m.mode, m.viewSec, m.actVM, m.actStopped)
	}
	press(m, "\x1b")
	if m.mode != modeInfo || m.infoSec != detReach || m.infoVM != "web" || !m.actStopped {
		t.Fatalf("Esc did not unwind to Reach: mode=%v sec=%v vm=%q actStopped=%v", m.mode, m.infoSec, m.infoVM, m.actStopped)
	}

	// Removed VM: Back returns to Machines with an explanation instead of opening another VM.
	press(m, "A")
	m.allVMs = m.allVMs[1:]
	m.setVMs(m.allVMs)
	press(m, "\x1b")
	if m.mode != modeList || m.info != nil || !strings.Contains(m.status, "no longer in the list") {
		t.Fatalf("Back after remove: mode=%v info=%v status=%q", m.mode, m.info, m.status)
	}

	// Replaced VM: Back returns to Machines without showing cached predecessor details.
	m = detailModel()
	m.loaded = true
	m.allVMs[0].Definition, m.allVMs[0].Instance = "def-1", "inst-1"
	m.setVMs(m.allVMs)
	m.openInfo()
	m.infoSec = detReach
	press(m, "A")
	m.allVMs[0].Definition = "def-2"
	m.setVMs(m.allVMs)
	press(m, "\x1b")
	if m.mode != modeList || m.info != nil || !strings.Contains(m.status, "was replaced") {
		t.Fatalf("Back after replace: mode=%v info=%v status=%q", m.mode, m.info, m.status)
	}

	// Restarted VM: Back returns to Machines without retaining previous-boot details.
	m = detailModel()
	m.loaded = true
	m.allVMs[0].Definition, m.allVMs[0].Instance = "def-1", "inst-1"
	m.setVMs(m.allVMs)
	m.openInfo()
	m.infoSec = detReach
	press(m, "A")
	m.allVMs[0].Instance = "inst-2"
	m.setVMs(m.allVMs)
	press(m, "\x1b")
	if m.mode != modeList || m.info != nil || !strings.Contains(m.status, "restarted") {
		t.Fatalf("Back after restart: mode=%v info=%v status=%q", m.mode, m.info, m.status)
	}
}

// A refusal names the action and keeps the VM's name as it is.
func TestRefusalsKeepVMNames(t *testing.T) {
	m := testModel()
	press(m, "d") // web is running
	if want := "Remove needs a stopped VM. web is running"; m.status != want {
		t.Errorf("remove: %q, want %q", m.status, want)
	}
	m.say("web is gone", true)
	if m.status != "web is gone" {
		t.Errorf("a VM name was capitalised: %q", m.status)
	}
	m.say("something else", true)
	if m.status != "Something else" {
		t.Errorf("an ordinary message: %q", m.status)
	}
}
