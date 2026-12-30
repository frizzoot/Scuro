package dashboard

import (
	"strings"
	"testing"

	"scuro/internal/app"
	"scuro/internal/helperipc"
)

func TestSectionsLiveWithTheirScreen(t *testing.T) {
	m := testModel()
	want := map[string]int{
		"Routes": screenNetwork, "Forwards": screenNetwork, "Images": screenAssets, "Disks": screenAssets,
		"VM Rules": screenAccess, "Policy Files": screenAccess, "Secrets": screenAccess,
		"Overview": screenHost, "GPUs": screenHost, "Drives": screenHost, "Interfaces": screenNetwork, "Kernels": screenAssets,
		"Inventory": screenHome, "Controls": screenHost,
		"Activity": screenHome, "Attention": screenHome, "Network Activity": screenNetwork, "VM Protections": screenAccess, "Doctor": screenHost,
	}
	for g, secs := range screenSections {
		for i, s := range secs {
			m.gotoSection(g, i)
			if got, sec := m.place(); got != g || sec != i {
				t.Errorf("%s: placed at screen %d section %d, want %d/%d", s.name, got, sec, g, i)
			}
			if w, ok := want[s.name]; ok && w != g {
				t.Errorf("%s is on %s", s.name, screenNames[g])
			}
			delete(want, s.name)
		}
	}
	if len(want) > 0 {
		t.Errorf("sections not found: %v", want)
	}
}

func TestPageOpenedFromASectionStaysOnIt(t *testing.T) {
	m := testModel()
	m.gotoSection(screenHost, 1) // GPUs (Storage list, Host screen)
	m.mode = modeConfirm
	m.confirmBack = modeStorage
	if g, _ := m.place(); g != screenHost {
		t.Errorf("a question about a GPU left the Host screen: %s", screenNames[g])
	}
	m.gotoSection(screenAssets, 0)
	m.mode, m.confirmBack = modeTypeConfirm, modeStorage
	if g, _ := m.place(); g != screenAssets {
		t.Errorf("a typed question about an image left Storage: %s", screenNames[g])
	}
}

func TestPositionAndRetiredKey(t *testing.T) {
	m := testModel()
	if got := m.position(); got != "Machines › All" {
		t.Errorf("position %q", got)
	}
	m.openInfo()
	if got := m.position(); got != "Machines › All › web › Overview" {
		t.Errorf("position %q", got)
	}
	m.mode = modeList
	if a := press(m, "7"); a != nil || m.mode != modeSettings || m.position() != "Settings" {
		t.Errorf("key 7: %v mode %v %q", a, m.mode, m.position())
	}
	m.mode = modeList
	if press(m, "!"); m.mode != modeSettings || m.setSec != 1 || m.screen() != screenHost {
		t.Errorf("key !: mode %v section %d screen %d", m.mode, m.setSec, m.screen())
	}
	m.mode = modeList
	// Each screen remembers its section.
	m.gotoSection(screenHost, 2)
	m.gotoScreen(screenMachines)
	m.gotoScreen(screenHost)
	if _, sec := m.place(); sec != 2 {
		t.Errorf("Host came back on section %d", sec)
	}
}

func TestSectionKeysWorkOnEveryScreen(t *testing.T) {
	m := testModel()
	m.gotoScreen(screenAccess)
	if m.mode != modeView || m.viewSec != viewVMRules {
		t.Errorf("Access opens on VM Rules: %v %d", m.mode, m.viewSec)
	}
	press(m, "]")
	if m.mode != modePolicies {
		t.Errorf("] on VM Rules: %v", m.mode)
	}
	press(m, "]")
	if m.mode != modeSecrets {
		t.Errorf("] on Policy Files: %v", m.mode)
	}
	press(m, "\x1b[D")
	if m.mode != modePolicies {
		t.Errorf("Left on Secrets: %v", m.mode)
	}
	m.gotoScreen(screenHost)
	for i := 0; i < len(screenSections[screenHost]); i++ {
		press(m, "]")
	}
	if g, sec := m.place(); g != screenHost || sec != 0 {
		t.Errorf("a full turn of ] did not come back: %d/%d", g, sec)
	}
	// Machines shows Running, All or Stopped: ] moves on and reloads the list.
	m.gotoSection(screenMachines, machinesSection(listRunning))
	if a := press(m, "]"); a == nil || a.Req.Op != helperipc.OpList || m.listSec != listAll || !m.wantAll() {
		t.Errorf("] on Running: %v section %d", a, m.listSec)
	}
	if a := press(m, "]"); a == nil || m.listSec != listStopped || !m.wantAll() {
		t.Errorf("] on All: %v section %d", a, m.listSec)
	}
	// One section: nothing to move.
	m.gotoScreen(screenSettings)
	if a := press(m, "]"); a != nil || m.mode != modeSettings {
		t.Errorf("] on Settings: %v %v", a, m.mode)
	}
	// Activity is the last section of Home.
	m.gotoSection(screenHome, sectionIndex(screenHome, "Activity"))
	if m.mode != modeMessages || m.screen() != screenHome {
		t.Errorf("Activity: %v on %d", m.mode, m.screen())
	}
}

func TestInventorySection(t *testing.T) {
	m := testModel()
	// A fresh dashboard opens Machines on the VM list; Inventory is the Home screen.
	if m.gotoScreen(screenMachines); m.mode != modeList {
		t.Fatalf("Machines opened on mode %v", m.mode)
	}
	if a := press(m, "1"); a == nil || a.Req.Op != opReport || m.mode != modeInventory {
		t.Fatalf("1: %v mode %v", a, m.mode)
	}
	if got := strings.Join(m.inventoryScreen(100, 20), "\n"); !strings.Contains(got, "Loading") && got == "" {
		t.Fatalf("no loading line: %q", got)
	}
	d := reportTestDeps()
	rep, err := app.ReadReport(d)
	if err != nil {
		t.Fatal(err)
	}
	m.result(dashResult{act: *reportAction(), resp: &helperipc.Response{}, rep: rep})
	got := strings.Join(m.inventoryScreen(100, 20), "\n")
	for _, want := range []string{"RESOURCE", "Machines", "1 running, 1 stopped"} {
		if !strings.Contains(got, want) {
			t.Errorf("screen lacks %q:\n%s", want, got)
		}
	}
	// Every row leads to a section that exists.
	for i, l := range m.inventoryRows() {
		m.gotoSection(screenHome, 0)
		m.repSel = i
		press(m, "\r")
		p, ok := inventoryPlace[l.Resource]
		if !ok && l.Resource == "Projects" {
			p.screen, p.section = screenHome, "Projects"
		}
		if g, sec := m.place(); g != p.screen || (screenSections[g][sec].key != p.section && screenSections[g][sec].name != p.section) {
			t.Errorf("%s opened %s/%s", l.Resource, screenNames[g], screenSections[g][sec].name)
		}
	}
	// Coming back to Machines returns to the view last shown there.
	m.gotoSection(screenMachines, machinesSection(listStopped))
	m.gotoScreen(screenNetwork)
	if m.gotoScreen(screenMachines); m.mode != modeList || m.listSec != listStopped {
		t.Errorf("Machines came back on mode %v view %d", m.mode, m.listSec)
	}
}

func TestNarrowNetworkSectionBarAndMouse(t *testing.T) {
	m := testModel()
	m.gotoSection(screenNetwork, sectionIndex(screenNetwork, "net-activity"))
	for _, w := range []int{60, 72, 80, 120} {
		m.w, m.h = w, 24
		out := plainScreen(m)
		row2 := strings.Split(out, "\n")[2]
		if !strings.Contains(row2, "[Network Activity]") {
			t.Errorf("width %d clipped active section: %q", w, row2)
		}
	}
	// At 60 cols compact mode ("← [Network Activity]"), clicking ← steps back to Interfaces.
	m.w, m.h = 60, 24
	m.drawn = strings.Split(m.render(), "\n")
	row2 := string(plainRow(m.drawn[2]))
	arrow := strings.Index(row2, "←")
	if arrow < 0 {
		t.Fatalf("expected compact ← indicator at 60 cols: %q", row2)
	}
	if _, ok := m.clickSectionRow(textCells(row2[:arrow])); !ok {
		t.Fatalf("click on compact ← was not handled")
	}
	if got := m.position(); got != "Network › Interfaces" {
		t.Fatalf("after clicking ←: got %q, want Network › Interfaces", got)
	}
}

func TestBreadcrumbsForSubPagesAndProjectNewVM(t *testing.T) {
	m := testModel()
	m.gotoSection(screenAssets, sectionIndex(screenAssets, "vaults"))
	m.mode = modeVault
	m.vaultName = "web"
	if !m.inPage() || m.position() != "Assets › Vaults › web" {
		t.Fatalf("vault breadcrumb: inPage=%v pos=%q", m.inPage(), m.position())
	}
	m.gotoSection(screenHome, sectionIndex(screenHome, "activity"))
	m.actDetail = 1
	if !m.inPage() || m.position() != "Home › Activity › Details" {
		t.Fatalf("activity breadcrumb: inPage=%v pos=%q", m.inPage(), m.position())
	}
	m.actDetail = 0
	m.gotoSection(screenHome, sectionIndex(screenHome, "projects"))
	m.projectPath = "/p/app/scuro.json"
	m.projectDetail = &app.ProjectResult{Name: "app", Path: m.projectPath}
	if !m.inPage() || m.position() != "Home › Projects › app" {
		t.Fatalf("project breadcrumb: inPage=%v pos=%q", m.inPage(), m.position())
	}
	m.openNewVM(m.projectPath, "app", modeView)
	if !m.inPage() || m.position() != "Home › Projects › app › New VM" {
		t.Fatalf("project New VM breadcrumb: inPage=%v pos=%q", m.inPage(), m.position())
	}
	press(m, "\x1b")
	if m.mode != modeView || m.viewSec != viewProjects || m.projectPath != "/p/app/scuro.json" {
		t.Fatalf("Esc from project New VM did not return to project: mode=%v sec=%v path=%q", m.mode, m.viewSec, m.projectPath)
	}
}

func TestHostRefreshAndOverlayBlocksClicks(t *testing.T) {
	m := testModel()
	m.gotoSection(screenHost, sectionIndex(screenHost, "overview"))
	if a := press(m, "r"); a == nil || a.Req.Op != opHost {
		t.Fatalf("r on Host Overview did not refresh host: %+v", a)
	}
	m.gotoSection(screenMachines, sectionIndex(screenMachines, "all"))
	m.w, m.h = 60, 20
	m.say(strings.Repeat("long status message ", 8), false)
	m.drawn = strings.Split(m.render(), "\n")
	if m.overlayStart <= 3 {
		t.Fatalf("expected overlayStart > 3 for multi-line status, got %d", m.overlayStart)
	}
	if !strings.Contains(string(plainRow(m.drawn[m.overlayStart])), "─") {
		t.Fatalf("expected divider at overlayStart row %d: %q", m.overlayStart, m.drawn[m.overlayStart])
	}
	prevSel := m.sel
	m.mouseKey(dashKey{code: keyClick, x: 5, y: m.overlayStart + 1})
	if m.sel != prevSel {
		t.Fatalf("click inside overlay changed selection from %d to %d", prevSel, m.sel)
	}
	m.mode = modeTypeConfirm
	m.tc.question = "Remove image workbench permanently?"
	m.tc.want = "workbench"
	m.w, m.h = 40, 6
	plainScreen(m)
	if _, fits := m.typeLines(m.w); fits {
		t.Fatalf("expected 40x6 to report fits=false for typeConfirm")
	}
	// Clicking an overlay covering New VM's Create and Start button must not click through.
	nv := newVMModel(t, "demo")
	nv.w, nv.h = 60, 14
	nv.say(strings.Repeat("long status message ", 8), false)
	nv.drawn = strings.Split(nv.render(), "\n")
	if nv.overlayStart <= 3 {
		t.Fatalf("expected overlayStart > 3 on New VM, got %d", nv.overlayStart)
	}
	if a := nv.mouseKey(dashKey{code: keyClick, x: 10, y: nv.overlayStart + 1}); a != nil {
		t.Fatalf("click on New VM status overlay triggered action: %+v", a)
	}
}
