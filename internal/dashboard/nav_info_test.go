package dashboard

import (
	"strings"
	"testing"
	"time"

	"scuro/internal/app"
	"scuro/internal/helperipc"
)

func TestHeaderHierarchyCountsAndDoctorFreshness(t *testing.T) {
	m := testModel()
	m.color = true
	m.depth = depthTrue
	m.fine = true
	m.w, m.h = 120, 36
	m.set.Theme = "Catppuccin Mocha"
	m.loaded = true
	m.listFull = true
	m.setVMs([]helperipc.VMInfo{
		{Name: "web", State: helperipc.StateRunning, Image: "debian"},
		{Name: "api", State: helperipc.StatePaused, Image: "debian"},
		{Name: "old", State: helperipc.StateStopped, Image: "debian"},
	})
	m.mode = modeList
	m.listSec = listRunning

	screen := m.themed(m.render())
	rows := strings.Split(strings.TrimPrefix(screen, m.activeTheme().s[surfCanvas].base), "\n")
	if len(rows) < 4 {
		t.Fatalf("expected >= 4 rows, got %d", len(rows))
	}
	// Row 1 keeps "Scuro Dashboard" verbatim on surfChrome.
	if !strings.Contains(stripSGR(rows[0]), "Scuro Dashboard") {
		t.Errorf("row 1 missing 'Scuro Dashboard': %q", stripSGR(rows[0]))
	}
	if !strings.HasPrefix(rows[0], m.activeTheme().s[surfChrome].bgCode) {
		t.Errorf("row 1 should use surfChrome background")
	}
	// Row 2 renders filled active primary tab (surfSelect inside surfChrome), no brackets.
	if !strings.HasPrefix(rows[1], m.activeTheme().s[surfChrome].bgCode) || !strings.Contains(rows[1], m.activeTheme().s[surfSelect].bgCode) {
		t.Errorf("row 2 should use surfChrome with filled surfSelect active tab")
	}
	if strings.Contains(stripSGR(rows[1]), "[2 Machines]") {
		t.Errorf("themed row 2 should use filled tab rather than brackets: %q", stripSGR(rows[1]))
	}
	// Row 3 shows Machines filter counts: Active (2) = running + paused, All (3), Stopped (1).
	row3 := stripSGR(rows[2])
	for _, want := range []string{"● Active (2)", "○ All (3)", "○ Stopped (1)"} {
		if !strings.Contains(row3, want) {
			t.Errorf("row 3 missing %q: %q", want, row3)
		}
	}

	// Doctor ✓ mark only appears when fresh, complete, and 0 warnings/errors.
	m.mode = modeView
	m.viewSec = viewDoctor
	m.now = time.Unix(2000, 0)
	m.doctor = []app.DoctorFinding{{Group: "Required", Level: "OK", Message: "/dev/kvm"}}
	m.readAt = map[string]time.Time{opDoctor: m.now.Add(-5 * time.Second)}
	if !strings.Contains(plainScreen(m), "Doctor ✓") {
		t.Errorf("fresh all-clear Doctor should show ✓:\n%s", plainScreen(m))
	}
	// Stale Doctor read must NOT show ✓.
	m.readAt[opDoctor] = m.now.Add(-10 * time.Minute)
	if strings.Contains(plainScreen(m), "Doctor ✓") {
		t.Errorf("stale Doctor read must not show ✓")
	}
	// Warning present must NOT show ✓ even when fresh.
	m.readAt[opDoctor] = m.now
	m.doctor = append(m.doctor, app.DoctorFinding{Group: "Optional", Level: "Warning", Message: "No IOMMU"})
	if strings.Contains(plainScreen(m), "Doctor ✓") {
		t.Errorf("Doctor with warning must not show ✓")
	}
}

func TestHomeAndHostSummariesAndRowBudget(t *testing.T) {
	// Host Overview 2-line summary shows % only for positive limits, No limit for 0, Unavailable for nil.
	m := hostModel()
	m.color = true
	m.depth = depthTrue
	m.fine = true
	m.set.Theme = "Nord"
	m.mode = modeHost
	m.w, m.h = 120, 36
	m.host.Limits = &helperipc.HostLimits{VCPULimit: 16, MemoryMiBLimit: 32768, VCPUsAllocated: 6, MemoryMiBAllocated: 12288}
	out := plainScreen(m)
	for _, want := range []string{"6 / 16 vCPUs", "CPU allocated 38%", "12 GiB / 32 GiB", "Mem allocated 38%", "Storage free", "47°C", "CPU temperature"} {
		if !strings.Contains(out, want) {
			t.Errorf("Host Overview summary missing %q:\n%s", want, out)
		}
	}
	// Framed cards rendered on themed wide Host Overview.
	if !strings.Contains(out, "╭─") || !strings.Contains(out, "╰") {
		t.Errorf("themed Host Overview missing rounded panel cards:\n%s", out)
	}
	// Zero limits show No limit (never 0%).
	m.host.Limits = &helperipc.HostLimits{VCPUsAllocated: 4, MemoryMiBAllocated: 4096}
	out = plainScreen(m)
	if !strings.Contains(out, "CPU · No limit") || !strings.Contains(out, "Mem · No limit") || strings.Contains(out, "allocated 0%") {
		t.Errorf("zero limits summary wrong:\n%s", out)
	}
	// Nil limits show Unavailable.
	m.host.Limits = nil
	out = plainScreen(m)
	if !strings.Contains(out, "Unavailable") {
		t.Errorf("nil limits summary missing Unavailable:\n%s", out)
	}

	// Home Inventory at 80x24 drops optional summary if it would squeeze data rows, and keeps project totals distinct from host limits.
	m.mode = modeInventory
	m.w, m.h = 80, 24
	m.homeIndexRead = true
	m.homeIndex = []app.ProjectResult{{Path: "/tmp/p.json", Name: "Alpha"}}
	m.rep = &app.ReportData{
		VMs:    []helperipc.VMInfo{{Name: "web", State: helperipc.StateRunning}, {Name: "old", State: helperipc.StateStopped}},
		Limits: &helperipc.HostLimits{VCPULimit: 16, MemoryMiBLimit: 32768, VCPUsAllocated: 2, MemoryMiBAllocated: 4096},
	}
	inv80 := plainScreen(m)
	if !strings.Contains(inv80, "Host limits (Allocated): 2 of 16 vCPUs · 4 GiB of 32 GiB") {
		t.Errorf("Home Inventory at 80x24 missing host limits line:\n%s", inv80)
	}
}

func TestLayoutDrivenMouseHitsAcrossTabsSectionsAndFooter(t *testing.T) {
	m := testModel()
	m.color = true
	m.depth = depthTrue
	m.fine = true
	m.set.Theme = "GitHub Dark"
	m.w, m.h = 100, 30
	m.loaded = true
	m.listFull = true
	m.setVMs([]helperipc.VMInfo{
		{Name: "web", State: helperipc.StateRunning, Image: "debian"},
		{Name: "old", State: helperipc.StateStopped, Image: "debian"},
	})
	m.mode = modeList
	m.listSec = listAll

	m.drawn = strings.Split(m.render(), "\n")
	if len(m.tabHits) != numScreens {
		t.Fatalf("expected %d tabHits, got %d", numScreens, len(m.tabHits))
	}
	// First and last clickable cells of a primary tab work; gap between tabs returns -1.
	netTab := m.tabHits[screenNetwork]
	if m.tabAt(netTab.start) != screenNetwork || m.tabAt(netTab.end-1) != screenNetwork {
		t.Errorf("tabAt failed on bounds [%d,%d)", netTab.start, netTab.end)
	}
	if m.tabAt(netTab.end) != -1 {
		t.Errorf("tabAt hit gap at %d, want -1", netTab.end)
	}

	// Section clicks (with counts) work on first/last cell and ignore gaps.
	if len(m.secHits) != 3 {
		t.Fatalf("expected 3 Machines filter secHits, got %d", len(m.secHits))
	}
	stoppedHit := m.secHits[2]
	if _, ok := m.clickSectionRow(stoppedHit.start - 1); ok {
		t.Errorf("click on gap before Stopped filter should be ignored")
	}
	if _, ok := m.clickSectionRow(stoppedHit.start); !ok || m.listSec != listStopped {
		t.Errorf("click on Stopped filter start col %d failed (listSec=%d)", stoppedHit.start, m.listSec)
	}

	// Footer keycap clicks work on first/last cell and ignore gaps.
	m.drawn = strings.Split(m.render(), "\n")
	if len(m.keyHits) == 0 {
		t.Fatal("expected keyHits to be populated")
	}
	lastKey := m.keyHits[len(m.keyHits)-1]
	if m.clickKeyLine(lastKey.end) != nil {
		t.Errorf("click past last key hint should be ignored")
	}
	// Clicking "q Quit" sets m.quit.
	if strings.HasPrefix(lastKey.entry, "q ") {
		m.clickKeyLine(lastKey.start)
		if !m.quit {
			t.Errorf("clicking 'q Quit' at col %d did not quit", lastKey.start)
		}
	}

	// Resize to 60x18 updates hit ranges cleanly (compact section arrows work).
	m.quit = false
	m.mode = modeNet
	m.netSec = secHost
	m.w, m.h = 60, 18
	m.drawn = strings.Split(m.render(), "\n")
	var prevArrow *hitSpan
	for i := range m.secHits {
		if m.secHits[i].idx == -1 {
			prevArrow = &m.secHits[i]
			break
		}
	}
	if prevArrow == nil {
		t.Fatalf("expected compact '←' arrow hit span at 60 cols, got %+v", m.secHits)
	}
	if _, ok := m.clickSectionRow(prevArrow.start); !ok || m.netSec != secRoutes {
		t.Errorf("clicking compact '←' arrow failed (netSec=%d)", m.netSec)
	}
}

func TestPR2ReviewFollowups(t *testing.T) {
	// 1. Attention filter set to warnings while an error exists must never show "All clear".
	m := testModel()
	m.w, m.h = 100, 32
	m.mode = modeInventory
	m.homeIndexRead = true
	m.homeIndex = []app.ProjectResult{
		{Path: "/tmp/app.json", Name: "app", Members: []app.MemberState{{Name: "web"}, {Name: "db"}}},
		{Path: "/tmp/other.json", Name: "other", Members: []app.MemberState{{Name: "lab"}}},
	}
	m.rep = &app.ReportData{
		VMs: []helperipc.VMInfo{{Name: "web", State: helperipc.StateRunning}},
		Images: []helperipc.ImageInfo{
			{Name: "broken", Error: "signature invalid"},
		},
	}
	m.attnView = attnWarnings // user filtered Attention to warnings only
	out := plainScreen(m)
	if strings.Contains(out, "All clear") || !strings.Contains(out, "1 error") {
		t.Errorf("filtered Attention caused false All clear:\n%s", out)
	}

	// 2. Scoped project summary shows project name + member count, not global project count.
	m.scope = homeScope{path: "/tmp/app.json", name: "app"}
	scopedOut := plainScreen(m)
	if strings.Contains(scopedOut, "2 projects") || !strings.Contains(scopedOut, "2 members") {
		t.Errorf("scoped Home summary contradicted Inventory:\n%s", scopedOut)
	}

	// 3. Machine header counts respect active search filter.
	m.mode = modeList
	m.listSec = listAll
	m.loaded = true
	m.listFull = true
	m.setVMs([]helperipc.VMInfo{
		{Name: "web", State: helperipc.StateRunning, Image: "debian"},
		{Name: "api", State: helperipc.StateRunning, Image: "debian"},
		{Name: "old", State: helperipc.StateStopped, Image: "debian"},
	})
	m.filter = "web"
	m.setVMs(m.allVMs)
	row3 := strings.Split(plainScreen(m), "\n")[2]
	for _, want := range []string{"Active (1)", "All (1)", "Stopped (0)"} {
		if !strings.Contains(row3, want) {
			t.Errorf("filtered Machines counts missing %q: %q", want, row3)
		}
	}

	// 4. Inventory summary reserves room for selected-row incomplete failure explanation at 80x25..80x28.
	m.mode = modeInventory
	m.scope = homeScope{}
	m.rep = &app.ReportData{
		VMs:    []helperipc.VMInfo{{Name: "web", State: helperipc.StateRunning}},
		Unread: map[string]string{"Host Access": "firewall rules unreadable"},
	}
	// Select the Host Access row (which carries the FirewallErr problem).
	rows := m.inventoryRows()
	for i, r := range rows {
		if r.Resource == "Host Access" {
			m.repSel = i
			break
		}
	}
	for _, h := range []int{25, 26, 27, 28} {
		m.w, m.h = 80, h
		scr := plainScreen(m)
		if !strings.Contains(scr, "firewall rules unreadable") {
			t.Errorf("80x%d hid selected-row failure explanation:\n%s", h, scr)
		}
	}

	// 5a. Host summary strip at 72 cols uses short labels without ellipsis clipping.
	hm := hostModel()
	hm.mode = modeHost
	hm.w, hm.h = 72, 30
	hm.host.Limits = &helperipc.HostLimits{VCPULimit: 16, MemoryMiBLimit: 32768, VCPUsAllocated: 6, MemoryMiBAllocated: 12288}
	h72 := plainScreen(hm)
	for _, want := range []string{"CPU 38%", "Mem 38%", "Disk free", "CPU temp"} {
		if !strings.Contains(h72, want) {
			t.Errorf("Host summary at 72 cols clipped or missing %q:\n%s", want, h72)
		}
	}

	// 5b. Long Network Activity destination preserves "0 matches · x Clear" at narrow width.
	m.mode = modeView
	m.viewSec = viewNetActivity
	m.w, m.h = 72, 24
	m.details = map[string]*helperipc.VMDetail{}
	m.netAct = map[string]*helperipc.NetActivity{}
	m.actDest = "very-long-service-hostname.internal.production.example.com:8443"
	na := plainScreen(m)
	if !strings.Contains(na, "0 matches · x Clear") {
		t.Errorf("long destination truncated actionable clear hint:\n%s", na)
	}
}
