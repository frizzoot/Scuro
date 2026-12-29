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
		"Activity": screenHome, "Attention": screenHome, "Network Activity": screenAccess, "Trust": screenHost, "Doctor": screenHost,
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
		if g, sec := m.place(); g != p.screen || screenSections[g][sec].name != p.section {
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
