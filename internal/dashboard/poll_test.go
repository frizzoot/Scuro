package dashboard

import (
	"strings"
	"testing"
	"time"

	"scuro/internal/app"
	"scuro/internal/helperipc"
)

// TestPollBudget: a costly source is read by the timer at most once per its
// interval; cheap sources are read on every tick.
func TestPollBudget(t *testing.T) {
	g := newRefreshGate()
	fw := app.DashAction{Req: helperipc.Request{Op: opForwards}}
	list := app.DashAction{Req: helperipc.Request{Op: helperipc.OpList}}
	now := time.Now()
	if !g.due(fw, now) {
		t.Fatal("first forwards read not due")
	}
	g.stamp(&fw)
	g.accept(fw)
	if g.due(fw, time.Now().Add(2*time.Second)) {
		t.Fatal("forwards read again inside its interval")
	}
	if !g.due(fw, time.Now().Add(pollEvery[opForwards])) {
		t.Fatal("forwards not due after its interval")
	}
	g.stamp(&list)
	g.accept(list)
	if !g.due(list, time.Now()) {
		t.Fatal("the VM list must be read on every tick")
	}
}

// TestVMStateChangeRereads: a VM changing state asks for forwards and host
// use at once, outside their intervals.
func TestVMStateChangeRereads(t *testing.T) {
	m := &dashModel{}
	m.setVMs([]helperipc.VMInfo{{Name: "web", State: "running"}})
	if m.vmsMoved {
		t.Fatal("the first list is not a change")
	}
	m.setVMs([]helperipc.VMInfo{{Name: "web", State: "running"}})
	if m.vmsMoved {
		t.Fatal("an unchanged list is not a change")
	}
	m.setVMs([]helperipc.VMInfo{{Name: "web", State: "stopped"}})
	if !m.vmsMoved {
		t.Fatal("running -> stopped not noticed")
	}
}

// TestClipKeepsBothEnds: a cut value keeps its distinguishing end and the
// exact width, and an uncut value is unchanged.
func TestClipKeepsBothEnds(t *testing.T) {
	cases := []struct {
		in   string
		n    int
		mid  bool
		want string
	}{
		{"sec-guest-1.4.6", 9, true, "sec-….4.6"},
		{"sec-guest-1.4.6", 9, false, "sec-gues…"},
		{"web", 9, true, "web"},
		{"abcdef", 4, true, "abc…"},
		{"abcdef", 1, true, "…"},
		{"abcdef", 0, true, ""},
	}
	for _, c := range cases {
		got := string(clipRunes([]rune(c.in), c.n, c.mid))
		if got != c.want {
			t.Errorf("clip(%q, %d, %v) = %q, want %q", c.in, c.n, c.mid, got, c.want)
		}
		if len([]rune(got)) > c.n {
			t.Errorf("clip(%q, %d) is %d wide", c.in, c.n, len([]rune(got)))
		}
	}
	m := &dashModel{w: 40}
	cols := []tcol{{head: "IMAGE", mid: true}, {head: "STATUS", last: true}}
	rows := [][]tcell{{{text: "sec-guest-very-long-name-1.4.6"}, {text: "Ready"}}}
	lines := m.table(cols, rows, -1, 20, 5)
	if !strings.Contains(lines[2], "1.4.6") || !strings.Contains(lines[2], "…") {
		t.Errorf("image tail lost: %q", lines[2])
	}
}

// TestTableSaysWhereItIs: a list longer than its room names the rows shown
// and the total; one that fits says nothing.
func TestTableSaysWhereItIs(t *testing.T) {
	m := &dashModel{w: 60}
	cols := []tcol{{head: "NAME", last: true}}
	var rows [][]tcell
	for i := 0; i < 30; i++ {
		rows = append(rows, []tcell{{text: "vm"}})
	}
	lines := m.table(cols, rows, 20, 60, 8)
	if len(lines) != 8 {
		t.Fatalf("table used %d lines of 8", len(lines))
	}
	if last := lines[len(lines)-1]; !strings.Contains(last, "Rows 17 to 21 of 30") {
		t.Errorf("footer = %q", last)
	}
	short := m.table(cols, rows[:3], 0, 60, 8)
	for _, l := range short {
		if strings.Contains(l, "Rows") {
			t.Errorf("a list that fits names its rows: %q", l)
		}
	}
}

// TestSectionSaysWhenOld: a section whose last good read is older than its
// reads should take says so in its row; a fresh one says nothing.
func TestSectionSaysWhenOld(t *testing.T) {
	m := testModel()
	m.mode = modeStorage
	m.stSec = stImages
	m.readAt = map[string]time.Time{opStorage: m.now.Add(-time.Second)}
	if got := m.contextLine(120); strings.Contains(got, "Last Read") {
		t.Errorf("fresh section warns: %q", got)
	}
	m.readAt[opStorage] = m.now.Add(-5 * time.Minute)
	if got := m.contextLine(120); !strings.Contains(got, "Last Read 5m Ago") {
		t.Errorf("old section does not warn: %q", got)
	}
}

// TestReselectFollowsTheObject: the selection follows its object when rows
// move, and stays inside the list when the object is gone.
func TestReselectFollowsTheObject(t *testing.T) {
	if i, ok := reselect([]string{"new", "a", "b"}, "b", 1); i != 2 || !ok {
		t.Errorf("moved row: %d %v", i, ok)
	}
	if i, ok := reselect([]string{"a"}, "gone", 5); i != 0 || ok {
		t.Errorf("gone row: %d %v", i, ok)
	}
	if i, _ := reselect(nil, "x", 3); i != 0 {
		t.Errorf("empty list: %d", i)
	}
}
