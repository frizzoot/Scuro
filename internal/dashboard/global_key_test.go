package dashboard

import (
	"testing"
)

// Every screen page shares the same global keys; this pins that each page
// still routes them through globalKey.
func TestPageGlobalKeys(t *testing.T) {
	pages := []dashMode{modeNet, modeHost, modePolicies, modeStorage, modeSecrets, modeInventory, modeSettings}
	for _, mode := range pages {
		rune_ := func(r rune) dashKey { return dashKey{code: keyRune, r: r} }

		m := testModel()
		m.mode = mode
		m.key(rune_('q'))
		if !m.quit {
			t.Errorf("mode %v: q did not quit", mode)
		}

		m = testModel()
		m.mode = mode
		m.status = "x"
		m.key(dashKey{code: keyEsc})
		if m.status != "" || m.mode != mode {
			t.Errorf("mode %v: Esc left status %q mode %v", mode, m.status, m.mode)
		}

		m = testModel()
		m.mode = mode
		m.key(rune_('?'))
		if m.mode != modeHelp || m.helpBack != mode {
			t.Errorf("mode %v: ? opened mode %v back %v", mode, m.mode, m.helpBack)
		}

		for d := '1'; d <= '7'; d++ {
			m = testModel()
			m.mode = mode
			m.key(rune_(d))
			if got, _ := m.place(); got != int(d-'1') {
				t.Errorf("mode %v: key %c went to screen %d", mode, d, got)
			}
		}
	}
}

// The pages that are not screens answer the keys that work on every screen.
func TestPagesAnswerGlobalKeys(t *testing.T) {
	open := map[string]func() *dashModel{
		"console log": func() *dashModel { m := testModel(); press(m, "l"); return m },
		"vault":       func() *dashModel { m := storageModel(); press(m, "\t"); m.stSec = stVaults; press(m, "\r"); return m },
		"secret":      func() *dashModel { m := secretsModel(); m.mode = modeSecrets; press(m, "\r"); return m },
	}
	for name, mk := range open {
		for _, key := range []string{"!", "3", "m", "\t"} {
			m := mk()
			before := m.mode
			press(m, key)
			if m.mode == before {
				t.Errorf("%s: %q did nothing", name, key)
			}
		}
		m := mk()
		press(m, "!")
		if m.screen() != screenHost {
			t.Errorf("%s: ! did not open Controls", name)
		}
	}
}
