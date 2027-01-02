package dashboard

import (
	"strings"
	"testing"
	"time"

	"scuro/internal/app"
	"scuro/internal/helperipc"
	"scuro/internal/policy"
)

// Every row's breakdown has as many resources as the row counts, for All and
// for each project.
func TestBreakdownAgreesWithRows(t *testing.T) {
	m := homeModel(t)
	m.rep.Vaults = append(m.rep.Vaults, helperipc.VaultInfo{Name: "gone", MiB: 1024}, helperipc.VaultInfo{Name: "bad", Error: "cannot read header"})
	m.rep.Disks = []helperipc.DiskInfo{{Name: "db", Bytes: 1 << 30}, {Name: "tmp", Ephemeral: true}, {Name: "old", Bytes: 2 << 30}}
	for _, scope := range []homeScope{{}, {"/p/app/scuro.json", "app"}, {"/p/edge/scuro.json", "edge"}} {
		m.setScope(scope)
		for _, l := range m.inventoryRows() {
			if l.Problem == hostWide {
				continue
			}
			n := 0
			for _, g := range m.breakdown(l.Resource) {
				if g.label != "Own" { // Own overlaps the state groups
					n += len(g.items)
				}
				if len(g.items) == 0 {
					t.Errorf("%s: empty group %s", l.Resource, g.label)
				}
			}
			if l.Resource == "Guest Kernels" {
				n -= len(m.breakdownGroup(l.Resource, "Need Attention")) // not counted as usable
			}
			if n != l.Count {
				t.Errorf("%q %s: breakdown has %d, row counts %d (%s)", scope.name, l.Resource, n, l.Count, l.Detail)
			}
		}
	}
	m.setScope(homeScope{})
	if got := m.breakdownGroup("Vaults", "Retained"); len(got) != 1 || got[0].label != "gone" {
		t.Errorf("retained vaults: %+v", got)
	}
	if got := m.breakdownGroup("Disks", "Retained"); len(got) != 1 || got[0].label != "old" {
		t.Errorf("a temporary disk is never retained: %+v", got)
	}
}

func (m *dashModel) breakdownGroup(resource, label string) []drillItem {
	for _, g := range m.breakdown(resource) {
		if g.label == label {
			return g.items
		}
	}
	return nil
}

// i on Images lists Usable and Not Usable; the one image not usable opens
// at once on Assets › Images, selected when the list arrives.
func TestBreakdownOpensResource(t *testing.T) {
	m := homeModel(t)
	m.repSel = rowIndex(m.inventoryRows(), "Images")
	press(m, "i")
	if m.mode != modeMenu || len(m.menu.items) != 2 || m.menu.items[1].label != "Not Usable" || !strings.Contains(m.menu.items[1].note, "1 image: old") {
		t.Fatalf("groups: %v %+v", m.mode, m.menu.items)
	}
	a := press(m, "\x1b[B\r")
	if g, s := m.place(); a == nil || a.Req.Op != opStorage || g != screenAssets || screenSections[g][s].name != "Images" {
		t.Fatalf("open: %+v %d/%d", a, g, s)
	}
	m.result(dashResult{act: *a, stor: &app.StorageData{Images: m.rep.Images}})
	if m.stSel[stImages] != 1 {
		t.Fatalf("the image is not selected: %d", m.stSel[stImages])
	}
	if !strings.Contains(plainScreen(m), "From Inventory · Esc Back") {
		t.Fatal(plainScreen(m))
	}
	// A key pressed before the list arrives keeps the user's place.
	press(m, "\x1b")
	m.repSel = rowIndex(m.inventoryRows(), "Images")
	press(m, "i")
	a = press(m, "\x1b[B\r")
	press(m, "\x1b[A") // Up, to the first image
	m.result(dashResult{act: *a, stor: &app.StorageData{Images: m.rep.Images}})
	if m.stSel[stImages] != 0 {
		t.Fatalf("a late list moved the selection: %d", m.stSel[stImages])
	}
	// Kernels are host-wide: a project has no breakdown of them.
	press(m, "1")
	m.setScope(homeScope{"/p/app/scuro.json", "app"})
	m.repSel = rowIndex(m.inventoryRows(), "Guest Kernels")
	if press(m, "i"); m.mode != modeInventory || !strings.Contains(m.status, "host-wide") {
		t.Fatalf("host-wide: %v %q", m.mode, m.status)
	}
}

func rowIndex(rows []app.ReportLine, name string) int {
	for i, r := range rows {
		if r.Resource == name {
			return i
		}
	}
	return -1
}

// The selected finding says what it affects and where Enter goes; i lists
// the VMs that use a failed image and opens one.
func TestAttentionPreviewAndAffectedVMs(t *testing.T) {
	m := homeModel(t)
	rep := *m.rep
	rep.VMs = []helperipc.VMInfo{
		{Name: "web", Label: "Web", Image: "old", State: helperipc.StateRunning, Health: helperipc.HealthOK},
		{Name: "db", Image: "old", State: helperipc.StateStopped},
	}
	m.result(dashResult{act: *reportAction(), resp: &helperipc.Response{}, rep: &rep})
	m.gotoSection(screenHome, sectionIndex(screenHome, "Attention"))
	m.viewSel[viewAttention] = findingIndex(m, "Image", "old")
	got := plainScreen(m)
	for _, want := range []string{"2 VMs use this image: db, web", "Opens Assets › Images", "First seen", "i Affected VMs"} {
		if !strings.Contains(got, want) {
			t.Errorf("preview lacks %q:\n%s", want, got)
		}
	}
	press(m, "i")
	if m.mode != modeMenu || len(m.menu.items) != 2 || m.menu.items[1].label != "Web (web)" {
		t.Fatalf("affected: %v %+v", m.mode, m.menu.items)
	}
	press(m, "\x1b[B\r")
	if g, _ := m.place(); g != screenMachines || m.vms[m.sel].Name != "web" {
		t.Fatalf("opened %d sel %d", g, m.sel)
	}
}

func findingIndex(m *dashModel, kind, key string) int {
	for i, f := range m.attnList() {
		if f.Kind == kind && f.Key == key {
			return i
		}
	}
	return -1
}

// A part that cannot be read keeps its findings as Unchecked, never cleared;
// a later read of it clears them. The time first seen survives refreshes.
func TestFindingsSurviveUnreadParts(t *testing.T) {
	m := homeModel(t)
	m.gotoSection(screenHome, sectionIndex(screenHome, "Attention"))
	first := m.rep.At
	pol := findingIndex(m, "Policy", "")
	if pol < 0 || m.attnList()[pol].first != first {
		t.Fatalf("policy finding: %+v", m.attnList())
	}
	next := func(change func(r *app.ReportData)) {
		r := *m.rep
		r.At = r.At.Add(time.Minute)
		r.Unread = map[string]string{}
		change(&r)
		m.result(dashResult{act: *reportAction(), resp: &helperipc.Response{}, rep: &r})
	}
	next(func(r *app.ReportData) {
		r.Policies = nil
		r.Unread["Policies"] = "permission denied"
	})
	f := m.attnList()[findingIndex(m, "Policy", "")]
	if f.unchecked != "permission denied" || f.first != first || f.checked != first {
		t.Fatalf("unread policies: %+v", f)
	}
	got := plainScreen(m)
	if !strings.Contains(got, "Unchecked") {
		t.Errorf("no Unchecked level:\n%s", got)
	}
	m.viewSel[viewAttention] = findingIndex(m, "Policy", "")
	if got := plainScreen(m); !strings.Contains(got, "Not checked since") {
		t.Errorf("preview does not say it is unchecked:\n%s", got)
	}
	// f: Unchecked shows only it; Warnings hides the errors and says so.
	press(m, "f")
	if m.mode != modeMenu || len(m.menu.items) != numAttnViews {
		t.Fatalf("f: %v", m.mode)
	}
	press(m, "\x1b[B\x1b[B\x1b[B\r")
	if l := m.attnList(); len(l) != 1 || l[0].Kind != "Policy" || !strings.Contains(plainScreen(m), "Unchecked: 1 of") {
		t.Fatalf("unchecked view: %+v %q", l, m.viewCount())
	}
	m.attnView = attnWarnings
	if got := plainScreen(m); !strings.Contains(got, "errors not shown") {
		t.Errorf("hidden errors are not mentioned:\n%s", got)
	}
	m.attnView = attnAll
	// Read again and valid: cleared.
	next(func(r *app.ReportData) { r.Policies = []app.PolFile{{File: "bad.json", Pol: &policy.Policy{}}} })
	if findingIndex(m, "Policy", "") >= 0 {
		t.Errorf("a policy read without problems is still listed: %+v", m.attnList())
	}
	// Retained vaults are named so, not as unused.
	next(func(r *app.ReportData) { r.Vaults = []helperipc.VaultInfo{{Name: "gone", MiB: 1024}} })
	if i := findingIndex(m, "Vault", "gone"); i < 0 || m.attnList()[i].Problem != "Kept, but its VM no longer exists" {
		t.Errorf("retained vault: %+v", m.attnList())
	}
}

// A saved VM that cannot be used needs attention, and its vault does not count
// as one that a removed VM left behind.
func TestFindingForAVMThatCannotBeUsed(t *testing.T) {
	m := homeModel(t)
	r := *m.rep
	r.At = r.At.Add(time.Minute)
	r.Vaults = []helperipc.VaultInfo{{Name: "old", MiB: 64}, {Name: "gone", MiB: 64}}
	r.UnreadVMs = []helperipc.Unread{{Name: "old", Problem: "the saved definition of old cannot be used"}}
	m.result(dashResult{act: *reportAction(), resp: &helperipc.Response{}, rep: &r})
	if findingIndex(m, "Machine", "old") < 0 || findingIndex(m, "Vault", "gone") < 0 || findingIndex(m, "Vault", "old") >= 0 {
		t.Errorf("findings: %+v", m.attnList())
	}
}
