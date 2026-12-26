package dashboard

import (
	"strings"
	"testing"
	"unicode/utf8"
)

// TestKeyLineKeepsHelp: when even the keys that stay longest are too wide,
// whole entries go and "? More" stays, so help is always one key away.
func TestKeyLineKeepsHelp(t *testing.T) {
	ks := []hk{{text: "Enter Details"}, {text: "b Back Up"}, {text: "g Recovery Keys"}, {text: "v Verify Backup"},
		{text: "r Restore"}, {text: hintHelp}, {text: "q Quit"}}
	for _, w := range []int{20, 40, 60} {
		line := packKeys(ks, w)
		if !strings.Contains(line, hintMore) || utf8.RuneCountInString(line)+1 > w {
			t.Errorf("width %d: %q", w, line)
		}
		for _, part := range strings.Split(line, "  ") {
			if part != hintMore && !strings.Contains(part, " ") {
				t.Errorf("width %d: an entry was cut: %q", w, line)
			}
		}
	}
	m := storageModel()
	m.stSec = stVaults
	m.stSel[stVaults] = 1
	for _, w := range []int{40, 60, 80} {
		if line := m.keyHint(w); !strings.Contains(line, "? ") || utf8.RuneCountInString(line)+1 > w {
			t.Errorf("Vaults at %d columns: %q", w, line)
		}
	}
}

// TestHelpNamesEveryKeyLineEntry: each key the line offers on Routes, and
// each renamed action, has its help row under the section it belongs to.
func TestHelpNamesEveryKeyLineEntry(t *testing.T) {
	has := func(topic, group, key, action string) bool {
		for _, e := range helpTopics[topic] {
			if e.group == group && e.keys == key && e.action == action {
				return true
			}
		}
		return false
	}
	for _, c := range [][4]string{
		{"Network", "Routes", "Enter", "Details"},
		{"Home", "Projects", "Enter", "Open"},
		{"Home", "Project", "d", "Remove Member"},
		{"Assets", "Vaults", "v", "Verify Backup"},
		{"Assets", "Vaults", "B", "Start Previous Boot Once"},
		{"Assets", "Images", "p", "Review Unusable"},
		{"Host", "GPUs", "t", "Take for VMs"},
		{"Host", "GPUs", "g", "Give Back to Host"},
	} {
		if !has(c[0], c[1], c[2], c[3]) {
			t.Errorf("help %s has no row %s %s %s", c[0], c[1], c[2], c[3])
		}
	}
	for _, e := range helpTopics["Access"] {
		if strings.HasPrefix(e.group, "Project") {
			t.Errorf("Projects help is still on Access: %+v", e)
		}
	}
}

// TestSettingsOrderByID: every row is in the order once, whatever its label.
func TestSettingsOrderByID(t *testing.T) {
	if len(settingRows) != len(settingOrder) || len(settingRows) != 12 {
		t.Fatalf("%d rows for %d ids", len(settingRows), len(settingOrder))
	}
	for i, r := range settingRows {
		if r.id != settingOrder[i] {
			t.Errorf("row %d is %q, want %q", i, r.id, settingOrder[i])
		}
	}
}

func TestHelpScrollsImmediatelyBackFromEnd(t *testing.T) {
	m := testModel()
	m.openHelp(modeList)
	press(m, "\x1b[F")
	m.render()
	last := m.helpTop
	press(m, "\x1b[A")
	m.render()
	if m.helpTop != last-1 {
		t.Fatalf("scrolling up from help end: top %d, want %d", m.helpTop, last-1)
	}
}

// The red of the help table and the key line comes from the label, and the
// red of a question or a menu from the action's own flag: both must agree.
func TestDangerLabelsMatchDangerActions(t *testing.T) {
	for _, a := range vmActions {
		if (a.level == confirmDanger) != dangerLabel(a.label) {
			t.Errorf("key %c %q: confirmDanger %v, red label %v", a.key, a.label, a.level == confirmDanger, dangerLabel(a.label))
		}
	}
	for _, e := range actionEntries {
		if e.danger != dangerLabel(e.label) {
			t.Errorf("menu %q: danger %v, red label %v", e.label, e.danger, dangerLabel(e.label))
		}
	}
	for _, label := range []string{"Remove Membership", "Disconnect", "Close Forward", "Delete Project", "Remove Rule", "Remove Rule Only"} {
		if !dangerLabel(label) {
			t.Errorf("%q is a danger entry in a menu but not red in help", label)
		}
	}
}
