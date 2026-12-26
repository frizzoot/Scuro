package dashboard

import (
	"strings"
	"testing"
)

// TestKeyLineKeysAreInHelp: every key the key line offers on a page is also
// in the help that page opens, so the two cannot drift apart.
func TestKeyLineKeysAreInHelp(t *testing.T) {
	general := map[string]bool{"Tab": true, "Esc": true, "q": true, "?": true, "↑↓": true, "←→": true, "↑": true, "↓": true}
	for _, ro := range []bool{false, true} {
		for md := modeList; md <= modeView; md++ {
			switch md {
			case modeHelp, modeConfirm, modeTypeConfirm, modeText, modeMenu, modeInput:
				continue // questions and the help itself: the key line is the whole story
			}
			for _, sec := range []int{0, 1, 2, 3, 4, 5} {
				m := testModel()
				m.readOnly, m.mode = ro, md
				m.stSec, m.netSec, m.setSec, m.infoSec, m.viewSec = sec%numStSections, sec%5, sec%2, sec%5, sec%numViews
				if md == modeVault {
					m.stSec = stVaults // a vault page is only opened from Vaults
				}
				m.helpBack = md
				var help []string
				for _, e := range m.helpRows() {
					help = append(help, e.keys)
				}
				all := strings.Join(help, " | ")
				for _, e := range m.pageKeys() {
					for _, part := range strings.Split(e.text, "  ") {
						key, _, _ := strings.Cut(part, " ")
						if general[key] || key == "" {
							continue
						}
						if !strings.Contains(all, key) {
							t.Errorf("mode %d section %d read-only %v: key line offers %q, help (%s) does not list it", md, sec, ro, part, m.helpTopic())
						}
					}
				}
			}
		}
	}
}

func TestEscReturns(t *testing.T) {
	m := homeModel(t)
	m.result(listResult(true, m.rep.VMs...))
	m.gotoSection(screenMachines, 0)
	m.setFilter("web")
	m.gotoSection(screenHome, 0)
	m.repSel = 1
	press(m, "i")
	press(m, "\x1b[B\r")
	if m.mode != modeList {
		t.Fatal("did not reach Machines")
	}
	press(m, "\x1b")
	press(m, "2")
	if m.listSec != listRunning || m.filter != "web" {
		t.Errorf("returned to %s with filter %q, expected Active with web", m.position(), m.filter)
	}
	m = homeModel(t)
	m.repSel = 1
	m.inventoryOpen()
	m.drawn = strings.Split(m.render(), "\n")
	m.key(dashKey{code: keyClick, x: strings.Index(string(plainRow(m.drawn[1])), "Network") + 1, y: 2})
	if m.screen() != screenNetwork {
		t.Fatal("mouse tab did not reach Network")
	}
	press(m, "\x1b")
	if m.screen() != screenNetwork {
		t.Errorf("mouse tab kept old return destination %s", m.position())
	}
}
