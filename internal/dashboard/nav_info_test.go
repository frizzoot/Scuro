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
