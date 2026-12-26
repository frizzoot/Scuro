package dashboard

import (
	"testing"

	"scuro/internal/app"
	"scuro/internal/helperipc"
)

func TestRefreshGateCoalescesAndDropsOlderAnswers(t *testing.T) {
	g := newRefreshGate()
	list := app.DashAction{Req: helperipc.Request{Op: helperipc.OpList}}
	if g.busy(list) {
		t.Fatal("busy before anything was sent")
	}
	first := list
	g.stamp(&first)
	if !g.busy(list) {
		t.Fatal("a timer read must wait for the one outstanding")
	}
	// A read the person asked for is never skipped, and is newer.
	second := list
	g.stamp(&second)
	// The newer answer comes first, then the older one arrives late.
	if !g.accept(second) {
		t.Fatal("the newest answer was dropped")
	}
	if g.accept(first) {
		t.Fatal("an older answer replaced a newer one")
	}
	if g.busy(list) {
		t.Fatal("still busy after both answers")
	}
	// Another VM's details are another source.
	a, b := app.DashAction{Req: helperipc.Request{Op: helperipc.OpInfo, Name: "a"}}, app.DashAction{Req: helperipc.Request{Op: helperipc.OpInfo, Name: "b"}}
	g.stamp(&a)
	if g.busy(b) {
		t.Fatal("details of b are not waiting for details of a")
	}
	// Changes are not reads: never counted, never dropped.
	stop := app.DashAction{Req: helperipc.Request{Op: helperipc.OpStop, Name: "a"}}
	g.stamp(&stop)
	if g.busy(stop) || !g.accept(stop) || stop.Seq != 0 {
		t.Fatal("a change went through the gate")
	}
}

func TestSelectionStaysOnTheObjectWhenRowsMove(t *testing.T) {
	m := testModel()
	set := func(units ...string) {
		var f []app.ForwardRow
		for _, u := range units {
			f = append(f, app.ForwardRow{Unit: u})
		}
		m.result(dashResult{act: app.DashAction{Req: helperipc.Request{Op: opForwards}}, fwds: f})
	}
	set("scuro-forward-a-1.service", "scuro-forward-b-2.service", "scuro-forward-c-3.service")
	m.netSel[secForwards] = 2 // c
	// A forward above it is closed elsewhere: c must stay selected.
	set("scuro-forward-b-2.service", "scuro-forward-c-3.service")
	if got := m.fwds[m.netSel[secForwards]].Unit; got != "scuro-forward-c-3.service" {
		t.Errorf("selection slid onto %s", got)
	}
	// The selected one goes away: the selection stays in range.
	set("scuro-forward-b-2.service")
	if m.netSel[secForwards] != 0 {
		t.Errorf("selection %d", m.netSel[secForwards])
	}

	// Storage: images.
	img := func(names ...string) *app.StorageData {
		d := &app.StorageData{}
		for _, n := range names {
			d.Images = append(d.Images, helperipc.ImageInfo{Name: n})
		}
		return d
	}
	m.result(dashResult{act: app.DashAction{Req: helperipc.Request{Op: opStorage}, Local: true}, stor: img("a", "b", "c")})
	m.stSel[stImages] = 1 // b
	m.result(dashResult{act: app.DashAction{Req: helperipc.Request{Op: opStorage}, Local: true}, stor: img("0", "a", "b", "c")})
	if got := m.stor.Images[m.stSel[stImages]].Name; got != "b" {
		t.Errorf("image selection slid onto %s", got)
	}
}
