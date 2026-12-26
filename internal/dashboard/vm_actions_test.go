package dashboard

import (
	"strings"
	"testing"

	"scuro/internal/helperipc"
)

// The key line and the help are read from the action table: every key in the
// table is in the help, and no hint offers a key that is not in the table.
func TestVMActionTableDrivesHintsAndHelp(t *testing.T) {
	hm := testModel()
	hm.w, hm.h = 160, 60
	press(hm, "?")
	help := plainRender(hm)
	for _, a := range vmActions {
		if !strings.Contains(help, " "+string(a.key)+" ") || !strings.Contains(help, a.label) || !strings.Contains(help, a.help) {
			t.Errorf("help lacks %q (%s)", string(a.key), a.help)
		}
		if a.build == nil || a.needs == "" {
			t.Errorf("%q has no builder or no state it needs", string(a.key))
		}
	}
	m := testModel()
	m.w = 200
	long := m.keyHint(200)
	for _, a := range vmActions {
		if a.hint > 0 && !strings.Contains(long, string(a.key)+" ") {
			t.Errorf("key line lacks %q: %q", string(a.key), long)
		}
	}
	m.readOnly = true
	for _, a := range vmActions {
		if h := m.keyHint(200); strings.Contains(h, " "+a.label+"  ") && a.hint > 0 {
			t.Errorf("read-only key line offers %q: %q", a.label, h)
		}
	}
	// Dispatch is the same table: each action refuses a VM in the wrong state
	// in words that name the state it needs.
	m = testModel()
	for _, a := range vmActions {
		if _, ok := vmActionFor(a.key); !ok {
			t.Errorf("%q is not dispatched", string(a.key))
		}
	}
	press(m, "j")
	press(m, "j") // old, stopped
	press(m, "r")
	if !m.statusE || !strings.Contains(m.status, "needs a running or paused VM") {
		t.Errorf("status %q", m.status)
	}
}

// A refresh between the question and the answer must not send the action to
// another VM, nor to a VM that has changed.
func TestConfirmedActionIsRefusedWhenTheVMChanged(t *testing.T) {
	ask := func() *dashModel {
		m := testModel()
		if a := press(m, "s"); a != nil || m.mode != modeConfirm {
			t.Fatalf("stop must ask first: %v %v", a, m.mode)
		}
		return m
	}
	vms := func(web helperipc.VMInfo) []helperipc.VMInfo {
		return []helperipc.VMInfo{web, {Name: "gpu", State: helperipc.StatePaused}, {Name: "old", State: helperipc.StateStopped}}
	}
	cases := map[string]helperipc.VMInfo{
		"is now stopped": {Name: "web", State: helperipc.StateStopped},
		"was restarted":  {Name: "web", State: helperipc.StateRunning, PID: 4242},
		"is now paused":  {Name: "web", State: helperipc.StatePaused},
	}
	for want, web := range cases {
		m := ask()
		m.setVMs(vms(web))
		if a := press(m, "y"); a != nil || !m.statusE || !strings.Contains(m.status, want) || m.busy != "" {
			t.Errorf("%s: act %v status %q busy %q", want, a, m.status, m.busy)
		}
	}
	// The list reorders and the selection moves: the answer still goes to web.
	m := ask()
	m.setVMs([]helperipc.VMInfo{{Name: "aaa", State: helperipc.StateRunning}, {Name: "web", State: helperipc.StateRunning}})
	m.sel = 0
	if a := press(m, "y"); a == nil || a.Req.Name != "web" {
		t.Errorf("the action left web: %+v", a)
	}
	// A VM that vanished.
	m = ask()
	m.setVMs([]helperipc.VMInfo{{Name: "gpu", State: helperipc.StatePaused}})
	if a := press(m, "y"); a != nil || !strings.Contains(m.status, "no longer exists") {
		t.Errorf("gone: %v %q", a, m.status)
	}
}

// A wide key line names the applicable actions. Details, Activity and Help
// stay at 80 columns.
func TestKeyLineNamesTheOptions(t *testing.T) {
	m := testModel()
	m.vms[0].TPM = "measured"
	wide := m.keyHint(200)
	for _, want := range []string{"Clone", "Attest", "Activity", "Details", "Forwards", "Help"} {
		if !strings.Contains(wide, want) {
			t.Errorf("wide key line lacks %q: %q", want, wide)
		}
	}
	for _, w := range []int{120, 100, 80} {
		h := m.keyHint(w)
		if n := len([]rune(h)); n+1 > w {
			t.Errorf("%d columns: key line is %d wide: %q", w, n, h)
		}
		if !strings.Contains(h, hintHelp) && !strings.Contains(h, hintMore) {
			t.Errorf("%d columns lacks ? Help or ? More: %q", w, h)
		}
		for _, want := range []string{"Details", "Actions", "Activity"} {
			if !strings.Contains(h, want) {
				t.Errorf("%d columns lacks %q: %q", w, want, h)
			}
		}
	}
	// The lifecycle keys follow the selected VM: a running one is offered Stop,
	// never Start, and a stopped one the other way round.
	for _, w := range []int{140, 100, 80} {
		h := m.keyHint(w)
		if !strings.Contains(h, "n New") || strings.Contains(h, "b Start") {
			t.Errorf("%d columns, running VM: %q", w, h)
		}
	}
	for _, w := range []int{140, 100} {
		if h := m.keyHint(w); !strings.Contains(h, "s Stop") {
			t.Errorf("%d columns, running VM lacks s Stop: %q", w, h)
		}
	}
	m.sel = 2 // "old" is stopped
	for _, w := range []int{140, 100, 80} {
		h := m.keyHint(w)
		if !strings.Contains(h, "b Start") || strings.Contains(h, "s Stop") || strings.Contains(h, "p Pause") {
			t.Errorf("%d columns, stopped VM: %q", w, h)
		}
	}
	m.sel = 0
	for _, w := range []int{140, 120, 100} {
		if h := m.keyHint(w); !strings.Contains(h, "/ Filter") {
			t.Errorf("%d columns lacks / Filter: %q", w, h)
		}
	}
	if h := m.keyHint(150); !strings.Contains(h, "Attest") {
		t.Errorf("150 columns lacks Attest: %q", h)
	}
	m.openInfo()
	if h := m.keyHint(140); !strings.Contains(h, "Attest") || !strings.Contains(h, "Activity") {
		t.Errorf("details key line: %q", h)
	}
}

func menuKeys(m *dashModel) []string {
	var keys []string
	for _, it := range m.menu.items {
		keys = append(keys, it.key)
	}
	return keys
}

func TestActionsMenuOffersOnlyWhatFits(t *testing.T) {
	m := testModel()
	press(m, "a") // web: running
	if m.mode != modeMenu || !strings.Contains(m.menu.title, "web") {
		t.Fatalf("a: mode %v title %q", m.mode, m.menu.title)
	}
	got := strings.Join(menuKeys(m), "")
	if !strings.Contains(got, "s") || !strings.Contains(got, "S") || strings.Contains(got, "b") || strings.Contains(got, "d") || !strings.Contains(got, "R") {
		t.Errorf("running VM: %q", got)
	}
	if out := plainScreen(m); !strings.Contains(out, "Lifecycle") || !strings.Contains(out, "Force Stop") {
		t.Errorf("menu does not show its groups and keys:\n%s", out)
	}
	press(m, "\x1b")
	press(m, "jj") // old: stopped
	press(m, "a")
	got = strings.Join(menuKeys(m), "")
	if !strings.Contains(got, "b") || !strings.Contains(got, "d") || !strings.Contains(got, "R") || strings.Contains(got, "s") || strings.Contains(got, "t") {
		t.Errorf("stopped VM: %q", got)
	}
}

func TestActionsMenuRunsTheKey(t *testing.T) {
	m := testModel()
	press(m, "a") // web: running
	for i, it := range m.menu.items {
		if it.key == "s" {
			m.menu.sel = i
		}
	}
	press(m, "\r")
	if m.mode != modeConfirm || m.confirm == nil || m.confirm.Req.Op != helperipc.OpStop {
		t.Fatalf("Stop from the menu must ask first: mode %v", m.mode)
	}
	press(m, "n")
	// Details from the menu opens the detail screen.
	press(m, "a")
	a := press(m, "\r") // first entry: Details
	if a == nil || a.Req.Op != helperipc.OpInfo || m.mode != modeInfo {
		t.Fatalf("Details from the menu: %+v mode %v", a, m.mode)
	}
	// A VM that changed under the menu is not acted on.
	m.mode = modeList
	press(m, "a")
	m.sel = 1
	m.setVMs(m.allVMs)
	if a := press(m, "\r"); a != nil || !m.statusE || !strings.Contains(m.status, "no longer selected") {
		t.Errorf("stale menu: %+v %q", a, m.status)
	}
}

func TestActionsMenuReadOnly(t *testing.T) {
	m := testModel()
	m.readOnly = true
	press(m, "a")
	for i, it := range m.menu.items {
		if it.key == "s" {
			m.menu.sel = i
		}
	}
	if press(m, "\r"); m.mode == modeConfirm {
		t.Error("read-only mode must not ask to stop a VM")
	}
}

func TestVMKeyLineOffersRenameAndAttestWhereTheyWork(t *testing.T) {
	m := testModel()
	m.w = 180
	if hint := m.keyHint(m.w); strings.Contains(hint, "R Rename") || strings.Contains(hint, "t Attest") {
		t.Fatalf("running VM without measured boot has invalid hints: %q", hint)
	}
	m.vms[0].TPM = "measured"
	press(m, "\r")
	m.infoSec = detSecurity
	if hint := m.keyHint(m.w); !strings.Contains(hint, "t Attest") {
		t.Fatalf("measured boot is missing its action: %q", hint)
	}
	m.vms[0].TPM = "waiting"
	if hint := m.keyHint(m.w); strings.Contains(hint, "t Attest") {
		t.Fatalf("pending attestation was offered: %q", hint)
	}
	m.mode = modeList
	m.listSec = listAll
	m.setVMs(m.allVMs)
	if !m.selectVM("old") {
		t.Fatal("missing stopped VM")
	}
	if hint := m.keyHint(m.w); !strings.Contains(hint, "R Edit Label") || strings.Contains(hint, "t Attest") {
		t.Fatalf("stopped VM hints: %q", hint)
	}
}
