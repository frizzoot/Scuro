package dashboard

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"scuro/internal/app"
	"scuro/internal/helperipc"
	"scuro/internal/router"
)

// liveModel is Live View of the demo VM analysis, and what its stream says.
func liveModel(t *testing.T, w, h int) (*demoHost, *dashModel, liveStatus) {
	t.Helper()
	d := newDemoHost(t)
	m, _ := d.open(w, h, nil)
	if !d.press(m, "w") || m.mode != modeInfo || m.infoSec != detLive || m.infoVM != "analysis" || m.live.instance != "demo-analysis" {
		t.Fatalf("w: mode %v section %d, %s %s", m.mode, m.infoSec, m.infoVM, m.live.instance)
	}
	return d, m, m.live.st
}

// with is st after a change of its network list.
func (s liveStatus) with(change func(*helperipc.WatchNetwork)) liveStatus {
	n := *s.rec.Network
	n.Entries = append([]helperipc.NetActivityRow(nil), n.Entries...)
	change(&n)
	s.rec.Network = &n
	return s
}

func blockedRow(host string, at time.Time) helperipc.NetActivityRow {
	return helperipc.NetActivityRow{Host: host, Port: 443, Kind: string(router.NoRule.Kind()), Code: string(router.NoRule), Count: 1, LastSeen: at, CanAllowRead: true}
}

func liveDests(m *dashModel) string {
	rows, _ := m.liveRows()
	var out []string
	for _, r := range rows {
		out = append(out, r.dest)
	}
	return strings.Join(out, " ")
}

func TestLiveViewShowsBlockedFirst(t *testing.T) {
	_, m, _ := liveModel(t, 120, 36)
	if got := liveDests(m); got != "cdn.example.net:443 github.com:22 github.com:443 pypi.org:443" {
		t.Errorf("rows: %s", got)
	}
	out := plainRender(m)
	for _, want := range []string{"[Live View]", "● Live", "CONSOLE LOG", "BLOCKED REQUESTS", "RECENT ACTIVITY", "DATA BUDGET", "CPU of 2 vCPUs", "scuro-agent: health ok", "Updated 14:30:00"} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q:\n%s", want, out)
		}
	}
	// A read-only dashboard shows it too, without the keys that change a VM.
	m.readOnly = true
	if out = plainRender(m); !strings.Contains(out, "BLOCKED REQUESTS") || strings.Contains(out, "Block Network") || strings.Contains(out, "s Stop") {
		t.Errorf("read-only:\n%s", out)
	}
}

// New rows neither move a selected row nor take the place of one on show.
func TestLiveViewHoldsTheSelection(t *testing.T) {
	_, m, st := liveModel(t, 120, 36)
	press(m, "\x1b[B\x1b[B")
	if m.live.sel == "" || m.netRowAt(m.live.sel) != "github.com:22" {
		t.Fatalf("selected %q", m.live.sel)
	}
	before := liveDests(m)
	st = st.with(func(n *helperipc.WatchNetwork) {
		n.Entries = append(n.Entries, blockedRow("new.example", demoNow), blockedRow("other.example", demoNow))
	})
	m.liveNews(st)
	if got := liveDests(m); got != before || m.netRowAt(m.live.sel) != "github.com:22" {
		t.Errorf("rows moved: %s, selected %q", got, m.live.sel)
	}
	if out := plainRender(m); !strings.Contains(out, "2 New") || !strings.Contains(out, "Home 2 New") || strings.Contains(out, "new.example") {
		t.Errorf("the count:\n%s", out)
	}
	// Up from the first row goes on to the new ones, and Home to the newest.
	press(m, "\x1b[A\x1b[A")
	if got := m.netRowAt(m.live.sel); got != "other.example:443" {
		t.Errorf("Up past the first: %q", got)
	}
	press(m, "\x1b[H")
	if rows, more := m.liveRows(); more != 0 || rows[0].key() != m.live.sel {
		t.Errorf("Home: %d new, selected %q", more, m.live.sel)
	}
	// Esc ends the selection first, and then leaves.
	press(m, "\x1b")
	if m.mode != modeInfo || m.live.sel != "" {
		t.Errorf("Esc: mode %v, selected %q", m.mode, m.live.sel)
	}
	press(m, "\x1b")
	if m.mode != modeList {
		t.Errorf("second Esc: mode %v", m.mode)
	}
	if name, _ := m.liveTarget(); name != "" || m.live.st.rec.VM != nil {
		t.Errorf("after leaving: %q %+v", name, m.live)
	}
}

// netRowAt is the destination of the row with this key.
func (m *dashModel) netRowAt(key string) string {
	for _, r := range m.allLiveRows() {
		if r.key() == key {
			return r.dest
		}
	}
	return ""
}

// When the router lets go of the selected row the selection ends.
func TestLiveViewSelectedRowGone(t *testing.T) {
	_, m, st := liveModel(t, 120, 36)
	press(m, "\x1b[B")
	m.liveNews(st.with(func(n *helperipc.WatchNetwork) { n.Entries = n.Entries[:1] }))
	if m.live.sel != "" || liveDests(m) == "" {
		t.Errorf("selected %q of %q", m.live.sel, liveDests(m))
	}
}

// The view stays on the boot that it opened with until the person asks for
// the next one.
func TestLiveViewStaysOnItsBoot(t *testing.T) {
	d, m, st := liveModel(t, 120, 36)
	st.phase = liveOver
	st.rec.End = &helperipc.WatchEnd{Reason: helperipc.WatchStopped}
	a := m.liveNews(st)
	if a == nil || a.Req.Op != helperipc.OpList || !a.Req.All {
		t.Fatalf("the list is not read after the end: %+v", a)
	}
	d.vms[0].info.State, d.vms[0].info.Instance = helperipc.StateStopped, ""
	if d.vms[0].info.Name != "analysis" {
		t.Fatal("the demo VMs have another order")
	}
	d.feed(m, a)
	out := plainRender(m)
	if m.infoVM != "analysis" || !strings.Contains(out, "○ Ended") || !strings.Contains(out, "analysis stopped") || strings.Contains(out, "Watch New Start") {
		t.Errorf("stopped:\n%s", out)
	}
	if !strings.Contains(out, "cdn.example.net:443") {
		t.Errorf("the last values are gone:\n%s", out)
	}
	if name, boot := m.liveTarget(); name != "analysis" || boot != "demo-analysis" {
		t.Errorf("it left the boot: %s %s", name, boot)
	}
	// Started again: an offer, and no move.
	d.vms[0].info.State, d.vms[0].info.Instance = helperipc.StateRunning, "demo-second"
	d.feed(m, a)
	if _, boot := m.liveTarget(); boot != "demo-analysis" {
		t.Errorf("it went to %s", boot)
	}
	if out = plainRender(m); !strings.Contains(out, "Press Enter to watch the new start") || !strings.Contains(out, "Watch New Start") || strings.Contains(out, "s Stop") {
		t.Errorf("no offer:\n%s", out)
	}
	// Nothing of the old boot can be allowed.
	m.liveSelect(m.allLiveRows(), 0)
	rows, _ := m.liveRows()
	m.netDetailFor(rows[0])
	if out = plainRender(m); strings.Contains(out, "Review a Rule") || !strings.Contains(out, "the VM stopped or restarted") {
		t.Errorf("details of the old boot:\n%s", out)
	}
	press(m, "\x1b")
	a = press(m, "\r")
	if _, boot := m.liveTarget(); boot != "demo-second" || a == nil || a.Req.Op != helperipc.OpLogs || a.Req.Follow.Instance != "demo-second" {
		t.Errorf("Enter: %s, %+v", boot, a)
	}
	if m.live.sel != "" || m.live.st.rec.VM != nil {
		t.Errorf("something of the old boot is left: %+v", m.live)
	}
}

func TestLiveViewWithoutAStream(t *testing.T) {
	_, m, st := liveModel(t, 120, 36)
	press(m, "\x1b[B")
	// Lost: the values stay and say that they are old.
	lost := st
	lost.phase = liveLost
	m.liveNews(lost)
	if out := plainRender(m); !strings.Contains(out, "○ Not Connected") || !strings.Contains(out, "The values are not current") || !strings.Contains(out, "cdn.example.net") {
		t.Errorf("lost:\n%s", out)
	}
	press(m, "\r")
	if out := plainRender(m); strings.Contains(out, "Review a Rule") || !strings.Contains(out, "while Live View is not connected") {
		t.Errorf("details while lost:\n%s", out)
	}
	press(m, "\x1b")
	m.liveNews(liveStatus{phase: liveRefused, why: `unknown op "watch"`})
	if out := plainRender(m); !strings.Contains(out, liveOldService) {
		t.Errorf("an older service:\n%s", out)
	}
	// A VM that does not run.
	for i := range m.allVMs {
		if m.allVMs[i].Name == "analysis" {
			m.allVMs[i].State = helperipc.StateStopped
		}
	}
	m.live = liveView{}
	if out := plainRender(m); !strings.Contains(out, "analysis does not run") || !strings.Contains(out, "Press b to start it") {
		t.Errorf("stopped:\n%s", out)
	}
	if name, boot := m.liveTarget(); name != "analysis" || boot != "" {
		t.Errorf("a stopped VM is read: %s %s", name, boot)
	}
	// An older service names no boot.
	for i := range m.allVMs {
		if m.allVMs[i].Name == "analysis" {
			m.allVMs[i].State, m.allVMs[i].Instance = helperipc.StateRunning, ""
		}
	}
	if out := plainRender(m); !strings.Contains(out, liveOldService) {
		t.Errorf("no boot in the list:\n%s", out)
	}
}

// The stated facts about the VM, one at a time.
func TestLiveViewNotices(t *testing.T) {
	_, m, st := liveModel(t, 120, 36)
	for _, c := range []struct {
		want   string
		change func(*helperipc.WatchRecord)
	}{
		{"Stopping analysis", func(r *helperipc.WatchRecord) {
			r.VM = &helperipc.WatchVM{State: helperipc.StateStopping}
		}},
		{"The state is not known: the helper does not answer", func(r *helperipc.WatchRecord) {
			r.VM = &helperipc.WatchVM{State: helperipc.StateUnavailable, Reason: "the helper does not answer"}
		}},
		{"Network blocked until it is restored or this VM stops", func(r *helperipc.WatchRecord) {
			r.Controls = &helperipc.WatchControls{NetworkBlocks: []string{helperipc.NetworkBlockVM}}
		}},
		{"The data budget is spent. It resets at: Midnight UTC", func(r *helperipc.WatchRecord) {
			b := *r.Budget
			b.State = "spent"
			r.Budget = &b
		}},
		{"Limited traffic is blocked until: Midnight UTC", func(r *helperipc.WatchRecord) {
			b := *r.Budget
			b.State = "unknown"
			r.Budget = &b
		}},
		{"The guest does not answer", func(r *helperipc.WatchRecord) {
			r.Resources = &helperipc.WatchResources{Reason: helperipc.WatchNoReply}
		}},
		{"This machine has no guest agent", func(r *helperipc.WatchRecord) {
			r.Resources = &helperipc.WatchResources{Reason: helperipc.WatchNoAgent}
		}},
	} {
		s := st
		c.change(&s.rec)
		m.liveNews(s)
		if out := plainRender(m); !strings.Contains(out, c.want) {
			t.Errorf("no %q:\n%s", c.want, out)
		}
	}
}

func TestLiveViewAllowReadOnly(t *testing.T) {
	_, m, _ := liveModel(t, 120, 36)
	press(m, "\r\r") // select the newest blocked request, then its details
	if m.mode != modeMenu || m.menu.title != "Network Activity Details" {
		t.Fatalf("details: mode %v", m.mode)
	}
	plainRender(m)
	a := press(m, "\x1b[B\r")
	if a == nil || a.Req.Op != helperipc.OpAllowRead || !a.Req.DryRun || a.Req.AllowRead != "cdn.example.net:443" || a.Req.ExpectedInstance != "demo-analysis" {
		t.Fatalf("preview: %+v", a)
	}
	rule := []string{"+ egress to cdn.example.net:443 (read-only)"}
	m.result(dashResult{act: *a, resp: &helperipc.Response{Apply: &helperipc.ApplyResult{Live: true, Base: "b1", Changes: rule, SavedDiffers: true, SavedChanges: rule}}})
	out := plainRender(m)
	if m.mode != modeMenu || !strings.Contains(out, "Allow read-only access to cdn.example.net:443 now and on future starts?") {
		t.Fatalf("review:\n%s", out)
	}
	c := press(m, "\x1b[B\r")
	if c == nil || c.Req.DryRun || c.Req.ApplyBase != "b1" || c.Req.ExpectedInstance != "demo-analysis" {
		t.Fatalf("change: %+v", c)
	}
	m.result(dashResult{act: *c, resp: &helperipc.Response{Apply: &helperipc.ApplyResult{Live: true, Changes: rule, SavedChanges: rule}}})
	if m.mode != modeInfo || m.infoSec != detLive || !strings.HasPrefix(m.status, "Rule applied. ") || !strings.HasSuffix(m.status, "now. Retry the request") {
		t.Errorf("after it: mode %v, %q", m.mode, m.status)
	}
	// The answer to a review that the person left opens nothing.
	a = press(m, "\r\x1b[B\r")
	if a == nil {
		plainRender(m)
		a = press(m, "\x1b[B\r")
	}
	m.busy = ""
	press(m, "\x1b\x1b\x1b")
	if a != nil {
		m.result(dashResult{act: *a, resp: &helperipc.Response{Apply: &helperipc.ApplyResult{Live: true, Base: "b1", Changes: rule}}})
	}
	if m.mode != modeList {
		t.Errorf("a late review took the screen: mode %v", m.mode)
	}
}

// The log stands still while the person reads older lines.
func TestLiveViewLog(t *testing.T) {
	_, m, _ := liveModel(t, 120, 36)
	lines := func(n int) string {
		var b strings.Builder
		for i := range n {
			fmt.Fprintf(&b, "line %d\n", i+1)
		}
		return b.String()
	}
	answer := func(a *app.DashAction, n int, ended bool) {
		m.result(dashResult{act: *a, resp: &helperipc.Response{Log: lines(n), Follow: &helperipc.LogFollow{LogPosition: *a.Req.Follow, Ended: ended}}})
	}
	a := m.liveLogAction()
	if a == nil || a.Req.Follow == nil || a.Req.Follow.Instance != "demo-analysis" {
		t.Fatalf("read: %+v", a)
	}
	answer(a, 200, false)
	if out := plainRender(m); !strings.Contains(out, "line 200 ") || strings.Contains(out, "Back ") && strings.Contains(out, "Lines Back") {
		t.Errorf("the end of the log:\n%s", out)
	}
	back := press(m, "\x1b[5~")
	if back == nil || back.Req.Lines != helperipc.MaxLogLines {
		t.Fatalf("PgUp asks for %+v", back)
	}
	answer(a, 300, false) // asked for before PgUp
	answer(back, 400, false)
	if m.liveLogAction() != nil {
		t.Error("the log is read while it is scrolled back")
	}
	if out := plainRender(m); !strings.Contains(out, "18 Lines Back") || !strings.Contains(out, "line 382 ") || strings.Contains(out, "line 383 ") {
		t.Errorf("scrolled back:\n%s", out)
	}
	// Past the first line there is nothing to scroll.
	for range 50 {
		press(m, "\x1b[5~")
		plainRender(m)
	}
	if out := plainRender(m); !strings.Contains(out, "│ line 1 ") {
		t.Errorf("the first line:\n%s", out)
	}
	a = press(m, "\x1b[F")
	if m.live.logOff != 0 || a == nil || a.Req.Lines == helperipc.MaxLogLines {
		t.Fatalf("End: back %d, %+v", m.live.logOff, a)
	}
	answer(a, 500, true)
	if m.liveLogAction() != nil {
		t.Error("the log of a boot that ended is read again")
	}
	// The answer for another boot is dropped.
	other := *a
	other.Req.Follow = &helperipc.LogPosition{Instance: "another"}
	answer(&other, 3, false)
	if !strings.Contains(m.live.log, "line 500") {
		t.Error("the log of another boot is shown")
	}
}

// Every layout and state fills the window exactly, with no line over its
// width, and the keys work in all of them.
func TestLiveViewSizes(t *testing.T) {
	_, m, st := liveModel(t, 120, 36)
	over := st
	over.phase = liveOver
	blocked := st
	blocked.rec.Controls = &helperipc.WatchControls{NetworkBlocks: []string{helperipc.NetworkBlockVM}}
	for _, s := range []liveStatus{st, {}, over, blocked, {phase: liveLost}, {phase: liveRefused, why: "no"}} {
		for _, layout := range []int{liveBalanced, liveFocusNetwork, liveFocusLog} {
			for _, depth := range []int{depthTrue, depth16} {
				for w := 20; w <= 180; w += 16 {
					for _, h := range []int{6, 10, 14, 18, 24, 40} {
						m.w, m.h, m.depth, m.liveLayout = w, h, depth, layout
						m.live.st, m.live.sel, m.live.held = s, "", nil
						if s.rec.Network != nil && h%4 == 0 {
							m.liveSelect(m.allLiveRows(), 2)
						}
						room := max(h-4, 1)
						if got := m.liveScreen(w, room); len(got) > room {
							t.Fatalf("%dx%d layout %d: %d lines for %d", w, h, layout, len(got), room)
						}
						frame := strings.Split(strings.TrimRight(plainRender(m), "\n"), "\n")
						if len(frame) > h {
							t.Fatalf("%dx%d layout %d: %d lines:\n%s", w, h, layout, len(frame), strings.Join(frame, "\n"))
						}
						for _, l := range frame {
							if n := textCells(l); n > w {
								t.Fatalf("%dx%d layout %d: %d columns: %q", w, h, layout, n, l)
							}
						}
					}
				}
			}
		}
	}
}

// A press selects a row, and a press on the selected row opens its details.
func TestLiveViewMouse(t *testing.T) {
	_, m, _ := liveModel(t, 120, 36)
	frame := strings.Split(plainRender(m), "\n")
	at := func(text string) (y, x int) {
		for i, l := range frame {
			if j := strings.Index(l, text); j >= 0 {
				return i, textCells(l[:j])
			}
		}
		t.Fatalf("no %q", text)
		return
	}
	y, x := at("github.com:22")
	m.liveClick(y, x)
	if got := m.netRowAt(m.live.sel); got != "github.com:22" {
		t.Fatalf("a press selects %q", got)
	}
	plainRender(m)
	m.liveClick(y, x)
	if m.mode != modeMenu || !strings.Contains(plainRender(m), "github.com:22") {
		t.Errorf("a second press: mode %v", m.mode)
	}
	press(m, "\x1b")
	plainRender(m)
	// The wheel scrolls the log over the log, and the list elsewhere.
	y, x = at("scuro-agent: health ok")
	_ = y
	if a := m.liveWheel(true, x); a == nil || a.Req.Op != helperipc.OpLogs {
		t.Errorf("the wheel over the log: %+v", a)
	}
	m.liveWheel(false, 100)
	if got := m.netRowAt(m.live.sel); got != "github.com:443" {
		t.Errorf("the wheel over the list: %q", got)
	}
}

// A key that acts on the VM never reaches another one when it has left the
// list.
func TestLiveViewKeysWithoutTheVM(t *testing.T) {
	_, m, _ := liveModel(t, 120, 36)
	var rest []helperipc.VMInfo
	for _, v := range m.allVMs {
		if v.Name != "analysis" {
			rest = append(rest, v)
		}
	}
	m.setVMs(rest)
	for _, k := range []string{"s", "S", "r", "N", "p", "d", "b", "o"} {
		if a := press(m, k); a != nil || m.mode != modeInfo || m.infoVM != "analysis" {
			t.Fatalf("%s: mode %v, %s, %+v", k, m.mode, m.infoVM, a)
		}
	}
}
