package dashboard

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"scuro/internal/app"
	"scuro/internal/helperipc"
)

// click draws the screen as the loop does and presses the left button on the
// first place in row y (from 0) where text starts.
func click(m *dashModel, y int, text string) *app.DashAction {
	m.drawn = strings.Split(m.render(), "\n")
	row := string(plainRow(m.drawn[y]))
	at := strings.Index(row, text)
	if at < 0 {
		panic("row " + row + " lacks " + text)
	}
	x := len([]rune(row[:at]))
	return m.mouseKey(dashKey{code: keyClick, x: x + 2, y: y + 1}) // the terminal counts from 1
}

func TestMouseKeyLine(t *testing.T) {
	m := testModel()
	last := m.h - 1
	click(m, last, "m Activity")
	if m.mode != modeMessages {
		t.Fatalf("m Activity: mode %v", m.mode)
	}
	m = testModel()
	click(m, last, "n New")
	if m.mode != modeLaunch && m.mode != modeText {
		t.Fatalf("n New: mode %v", m.mode)
	}
	// A question is answered with the mouse too.
	m = testModel()
	press(m, "s")
	if a := click(m, last, "y Confirm"); a == nil || a.Req.Op == "" {
		t.Fatalf("y Confirm: %+v", a)
	}
	m = testModel()
	press(m, "s")
	if a := click(m, last, "Any other key"); a != nil || m.mode != modeList || m.status != "Cancelled" {
		t.Fatalf("cancel: %+v mode %v %q", a, m.mode, m.status)
	}
	// A page: Esc Back goes back.
	m = testModel()
	press(m, "\r")
	click(m, last, "Esc Back")
	if m.mode != modeList {
		t.Fatalf("Esc Back: mode %v", m.mode)
	}
	// Entries that need a direction do nothing.
	m = testModel()
	if a := click(m, last, "↑↓ Select"); a != nil || m.mode != modeList {
		t.Fatalf("arrows: %+v", a)
	}
}

func TestMouseSections(t *testing.T) {
	m := netModel()
	click(m, 2, "Forwards")
	if m.netSec != secForwards {
		t.Fatalf("Forwards: section %d", m.netSec)
	}
	m = testModel()
	click(m, 2, "Stopped")
	if m.listSec != listStopped {
		t.Fatalf("Stopped: section %d", m.listSec)
	}
	// The sections of a VM's details.
	m = detailModel()
	click(m, 2, "Security")
	if m.infoSec != detSecurity {
		t.Fatalf("Security: section %d", m.infoSec)
	}
	// A tab opens its screen from a page, too.
	click(m, 1, "Assets")
	if m.mode != modeStorage {
		t.Fatalf("Assets tab from details: mode %v", m.mode)
	}
}

func TestWheelScrollsDetailSections(t *testing.T) {
	m := detailModel()
	m.infoSec = detSecurity
	m.infoTop = 5
	m.wheel(true)
	if m.infoTop >= 5 || m.mode != modeInfo {
		t.Fatalf("wheel up in a section: top %d mode %v", m.infoTop, m.mode)
	}
}

// nvScreenRow is the screen row of a form item, as last drawn.
func nvScreenRow(m *dashModel, item int) int {
	m.render()
	return 3 + slices.Index(m.nv.lines, item) - m.nv.top
}

func TestMouseSelectsNewVMSettings(t *testing.T) {
	writeDebianKey(t, t.TempDir())
	m := newVMModel(t, "abc")
	m.w, m.h = 100, 30
	click(m, nvScreenRow(m, nvGroupResources), "Resources")
	if m.nv.sel != nvGroupResources {
		t.Fatalf("item %d selected, want Resources", m.nv.sel)
	}
	click(m, nvScreenRow(m, nvGroupResources), "Resources")
	if !m.nvOpen(nvGroupResources) {
		t.Fatal("a second click did not open Resources")
	}
	click(m, nvScreenRow(m, nvMemory), "Memory")
	if m.nv.sel != nvMemory {
		t.Fatalf("setting %d selected, want Memory", m.nv.sel)
	}
	click(m, nvScreenRow(m, nvActions), "Create and Start")
	if m.nv.sel != nvActions || m.nvActs()[m.nvActIndex()] != nvActStart {
		t.Fatalf("Create and Start not selected: %d %d", m.nv.sel, m.nv.act)
	}
	if a := click(m, nvScreenRow(m, nvActions), "Create and Start"); a == nil || a.Req.Op != opNewVMStart || a.Connect {
		t.Fatalf("a second click: %+v %q", a, m.status)
	}
}

func TestClickFromAnOldFrameCannotActOnNewSelection(t *testing.T) {
	m := testModel()
	m.w = 180
	m.drawn = strings.Split(m.render(), "\n")
	line := string(plainRow(m.drawn[m.h-1]))
	at := strings.Index(line, "p Pause")
	if at < 0 {
		t.Fatalf("pause hint missing from %q", line)
	}
	x := len([]rune(line[:at])) + 1
	event := fmt.Sprintf("\x1b[<0;%d;%dM", x, m.h)
	var actions []app.DashAction
	m.inputBatch([]byte("j"+event), func(a app.DashAction) { actions = append(actions, a) })
	if v, ok := m.selected(); !ok || v.Name != "gpu" || len(actions) != 0 {
		t.Fatalf("selection after j and old click = %q, actions = %+v", v.Name, actions)
	}
	if a := click(m, m.h-1, "p Resume"); a == nil || a.Req.Op != helperipc.OpResume || a.Req.Name != "gpu" {
		t.Fatalf("redrawn Resume action = %+v", a)
	}
}

func TestMouseNavigationKeepsNewVMForm(t *testing.T) {
	m := newVMModel(t, "abc")
	m.w, m.h = 100, 30
	click(m, 1, "Assets")
	click(m, 2, "New VM")
	press(m, "q")
	if m.mode != modeLaunch || m.nv.label != "abc" {
		t.Fatalf("navigation left the form in mode %v, label %q", m.mode, m.nv.label)
	}
	nvRow(m, nvMemory)
	click(m, 1, "Assets")
	press(m, "\t")
	if m.mode != modeMenu {
		t.Fatalf("navigation left the setting chooser in mode %v", m.mode)
	}
	press(m, "\x1b")
	press(m, "\x1b")
	if m.mode != modeList {
		t.Fatalf("Esc did not leave the form: mode %v", m.mode)
	}
}

func TestMouseMapsNewVMRowsAfterResize(t *testing.T) {
	m := newVMModel(t, "abc")
	m.w, m.h = 100, 10
	m.nv.sel = nvActions
	m.render()
	if m.nv.top == 0 {
		t.Fatal("short form did not scroll")
	}
	m.h = 100
	m.render()
	click(m, nvScreenRow(m, nvGroupStorage), "Storage")
	if m.nv.sel != nvGroupStorage || m.nv.top != 0 {
		t.Fatalf("resized form selected %d at offset %d", m.nv.sel, m.nv.top)
	}
}
