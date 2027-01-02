package dashboard

import (
	"fmt"
	"strings"

	"scuro/internal/app"
	"scuro/internal/helperipc"
	"scuro/internal/term"
)

// keyHint is the key line at the bottom, shortened to fit the window. Each
// entry is a key followed by what it does, with the action capitalized.
//
// Every page lists its keys once, in display order, each with a priority
// (hk): 0 stays at every width, higher numbers go first when the window is
// narrow. "? Help" has priority 0, and reads "? More" when anything was
// left out, so a key that does not fit is never dropped without a sign; the
// help screen lists them all.
func (m *dashModel) keyHint(w int) string {
	ks := m.pageKeys()
	if m.idleLocked && (isScreenMode(m.mode) || m.mode == modeInfo || m.mode == modeLogs) {
		ks = append([]hk{{text: "u Resume Editing", short: "u Resume"}}, ks...)
	}
	// Tab goes to the next screen.
	next := "Tab " + screenNames[(m.screen()+1)%numScreens]
	for i := range ks {
		if ks[i].text == hintTab {
			ks[i].text = next
		}
	}
	return packKeys(ks, w)
}

// hk is one entry of a key line: "k Label", an optional shorter form used
// when the window is narrow, and its priority (0 is kept longest).
type hk struct {
	text, short string
	prio        int
}

const (
	hintTab  = "Tab"    // replaced by "Tab " and the next screen's name
	hintHelp = "? Help" // replaced by keyMore when entries are left out
	hintMore = "? More"
)

// packKeys returns the widest form of the line that fits in w: all entries,
// then all with their short labels, then without the highest priority, and
// so on.
func packKeys(ks []hk, w int) string {
	top := 0
	for _, k := range ks {
		top = max(top, k.prio)
	}
	var line string
	for p := top; p >= 0; p-- {
		for _, short := range []bool{false, true} {
			var parts []string
			dropped := false
			for _, k := range ks {
				if k.prio > p {
					dropped = true
					continue
				}
				t := k.text
				if short && k.short != "" {
					t = k.short
				}
				parts = append(parts, t)
			}
			if dropped {
				for i, t := range parts {
					if t == hintHelp {
						parts[i] = hintMore
					}
				}
			}
			line = strings.Join(parts, "  ")
			if textCells(line)+1 <= w {
				return line
			}
		}
	}
	return hardPack(ks, w)
}

// hardPack is the last resort when even the priority-0 keys are too wide:
// whole entries go from the right until the line fits, but "? More" stays,
// so the help that lists every key is always one key away.
func hardPack(ks []hk, w int) string {
	var parts []string
	help := -1
	for _, k := range ks {
		if k.prio > 0 {
			continue
		}
		t := k.text
		if k.short != "" {
			t = k.short
		}
		if t == hintHelp {
			help = len(parts)
			t = hintMore
		}
		parts = append(parts, t)
	}
	for len(parts) > 1 && textCells(strings.Join(parts, "  "))+1 > w {
		drop := len(parts) - 1
		if drop == help {
			drop--
		}
		if drop < 0 {
			break
		}
		parts = append(parts[:drop], parts[drop+1:]...)
		if drop < help {
			help--
		}
	}
	return strings.Join(parts, "  ")
}

// pageKeys are the keys of the page showing, in key-line order: select,
// section, actions, screen switch, help, quit.
func (m *dashModel) pageKeys() []hk {
	sel := hk{text: "↑↓ Select"}
	sec := hk{text: "←→ Section", prio: 1}
	tab := hk{text: hintTab, prio: 2}
	help := hk{text: hintHelp}
	quit := hk{text: "q Quit"}
	prevNext := hk{text: "↑ Previous  ↓ Next", short: "↑↓ Switch"}
	k := func(prio int, text string) hk { return hk{text: text, prio: prio} }
	ks := func(prio int, text, short string) hk { return hk{text: text, short: short, prio: prio} }
	ro := m.readOnly
	switch m.mode {
	case modeSecrets:
		if ro {
			return []hk{sel, sec, k(0, "Enter Open"), tab, help, quit}
		}
		return []hk{sel, sec, k(0, "Enter Open"), ks(1, "n New Secret", "n New"), tab, help, quit}
	case modeSecret:
		if ro {
			return []hk{k(0, "↑↓ Switch"), k(1, "u Used By"), k(1, "PgUp/PgDn Scroll"), k(0, "Esc Back"), help}
		}
		return []hk{k(0, "↑↓ Switch"), ks(0, "e Change Value", "e Change"), k(1, "u Used By"), k(0, "d Remove"), k(1, "PgUp/PgDn Scroll"), k(0, "Esc Back"), help}
	case modePolicies:
		if ro {
			return []hk{sel, k(0, "Enter View"), ks(0, "a Compare With VM", "a Compare"), tab, help, quit}
		}
		if f, ok := m.pickedPolicy(); ok && f.Pol == nil {
			return []hk{sel, sec, k(0, "Enter View"), k(0, "e Edit"), k(1, "n New"), k(3, hintTab), help, quit}
		}
		return []hk{sel, sec, k(0, "Enter View"), ks(0, "a Apply to VM", "a Apply"), k(1, "n New"), k(2, "e Edit"), k(2, "c Copy"), k(2, "r New VM"), k(3, hintTab), help, quit}
	case modePolicy:
		if ro {
			return []hk{prevNext, ks(0, "a Compare With VM", "a Compare"), k(1, "PgUp/PgDn Scroll"), k(0, "Esc Back"), help}
		}
		if f, ok := m.pickedPolicy(); ok && f.Pol == nil {
			// An invalid file can only be edited: the rest would be refused.
			return []hk{prevNext, k(0, "e Edit"), k(1, "PgUp/PgDn Scroll"), k(0, "Esc Back"), help}
		}
		return []hk{prevNext, ks(0, "a Apply to VM", "a Apply"), k(0, "e Edit"), k(2, "c Copy"), k(1, "r New VM"), k(2, "PgUp/PgDn Scroll"), k(0, "Esc Back"), help}
	case modeFwdPick:
		return []hk{k(1, "↑↓ Select"), k(0, "Enter Choose"), k(0, "Esc Cancel"), help}
	case modeLaunch:
		if m.nv.review {
			return []hk{k(0, "↑↓ Scroll"), k(1, "PgUp/PgDn Page"), k(0, "Esc Back")}
		}
		out := []hk{k(2, "↑↓ Setting"), k(0, "Enter Change"), ks(2, "v Review Policy", "v Review"), k(1, "p Capacity")}
		switch {
		case m.nvVaultLogin() && m.nvConnectWhy() == "":
			out = append(out, ks(0, "y Create and Start", "y Start"), ks(1, "c Create and Connect", "c Connect"))
		case m.nvConnectWhy() == "":
			out = append(out, ks(0, "c Create and Connect", "c Connect"), ks(1, "y Create and Start", "y Start"))
		default:
			out = append(out, ks(1, "y Create and Start", "y Start"))
		}
		return append(out, ks(1, "s Save Stopped", "s Save"), k(0, "Esc Cancel"), help)
	case modeTypeConfirm:
		if _, fits := m.typeLines(max(m.w, 20)); !fits {
			return []hk{k(0, "Esc Cancel")}
		}
		return []hk{k(0, "Enter Confirm"), k(0, "Esc Cancel")}
	case modeText:
		return []hk{k(0, "Enter Continue"), k(0, "Esc Cancel")}
	case modeMenu:
		if m.menu.infoPage > 0 {
			more := k(1, "PgUp/PgDn Scroll")
			if !m.menu.infoSeen {
				more = k(0, "PgDn Read more")
			}
			return []hk{more, k(0, "↑↓ Choose"), k(1, "Enter Select"), k(0, "Esc Back")}
		}
		if m.menu.tone != dialogNone && len(m.menu.items) == 1 {
			return []hk{k(0, "Enter Close"), k(0, "Esc Close")}
		}
		return []hk{k(1, "↑↓ Select"), k(0, "Enter Choose"), k(0, "Esc Cancel")}
	case modeStorage:
		if m.stSec == stVaults {
			if ro {
				return []hk{k(2, "↑↓ Select"), sec, k(0, "Enter Details"), ks(1, "v Verify Backup", "v Verify"), help, quit}
			}
			return []hk{k(3, "↑↓ Select"), k(3, "←→ Section"), k(0, "Enter Details"), k(1, "b Back Up"), ks(2, "g Recovery Keys", "g Keys"), ks(1, "v Verify Backup", "v Verify"),
				k(1, "r Restore"), k(2, "u Upgrade"), k(2, "d Remove"), help, quit}
		}
		out := []hk{sel, k(0, "←→ Section")}
		if !ro {
			switch m.stSec {
			case stImages:
				out = append(out, k(1, "r New VM"), k(1, "d Remove"), k(1, "s Sign"), ks(2, "p Review Unusable", "p Unusable"))
			case stGPUs:
				out = append(out, ks(1, "t Take for VMs", "t Take"), ks(1, "g Give Back to Host", "g Give Back"))
			case stDrives, stKernels:
			default:
				out = append(out, k(1, "d Remove"))
			}
		}
		return append(out, tab, help, quit)
	case modeVault:
		if ro {
			return []hk{k(1, "↑↓ Scroll"), ks(0, "v Verify Backup", "v Verify"), k(0, "Esc Back"), help}
		}
		out := []hk{k(1, "↑↓ Scroll"), k(1, "b Back Up"), ks(2, "g Recovery Keys", "g Keys"), ks(1, "v Verify Backup", "v Verify"), k(1, "r Restore"), k(2, "u Upgrade")}
		if v := m.vaultDetail; v != nil && v.Upgrade != "" && !v.InUse && !v.Busy && v.Error == "" {
			out = append(out, ks(1, "B Start Previous Boot Once", "B Previous Boot"))
		}
		return append(out, k(0, "Esc Back"), help)
	case modeInventory:
		ctrlPrio := 4
		if m.controlErr != "" || (m.control != nil && app.ControlSummary(m.control) != "") {
			ctrlPrio = 1
		}
		return []hk{sel, sec, k(0, "Enter Open"), k(1, "i Breakdown"), k(0, "p Project"), k(2, "r Refresh"), k(ctrlPrio, "! Controls"), tab, help, quit}
	case modeView:
		if m.viewSec == viewProjects {
			if m.projectPath != "" {
				keys := []hk{k(1, "↑↓ Scroll"), k(1, "r Check"), ks(2, "p Use Project", "p Use")}
				if !ro {
					keys = append(keys, m.projectEditKeys()...)
				}
				return append(keys, k(0, "Esc Back"), help)
			}
			keys := []hk{sel, sec, k(0, "Enter Open"), k(1, "p Project"), k(1, "o Open Directory")}
			if !ro {
				keys = append(keys, k(0, "n New"))
				if len(m.projects) > 0 {
					keys = append(keys, k(1, "d Delete"))
				}
			}
			return append(keys, k(2, "r Check"), tab, help, quit)
		}
		if m.viewSec == viewAttention {
			keys := []hk{sel, sec}
			if len(m.attnList()) > 0 {
				keys = append(keys, k(0, "Enter Open"))
			}
			if len(m.imageUsers()) > 0 {
				keys = append(keys, ks(1, "i Affected VMs", "i VMs"))
			}
			if m.attnTally()[attnAll] > 0 {
				keys = append(keys, k(1, "f Show"))
			}
			return append(keys, k(1, "p Project"), k(2, "r Recheck"), tab, help, quit)
		}
		if m.viewSec == viewVMRules {
			keys := []hk{sel, sec, k(0, "Enter Details")}
			if ro {
				keys = append(keys, ks(1, "P Compare With File", "P Compare"))
			} else {
				keys = append(keys, ks(1, "P Apply Policy File", "P Apply"), ks(2, "s Save Policy As", "s Save As"))
			}
			return append(keys, ks(1, "o Show Routes", "o Routes"), k(3, "r Refresh"), tab, help, quit)
		}
		if m.viewSec == viewNetActivity {
			keys := []hk{sel, sec, k(0, "Enter Details"), k(1, "f Show")}
			if m.netFilterNote() != "" {
				keys = append(keys, k(0, "x Clear"))
			}
			return append(keys, k(2, "r Refresh"), tab, help, quit)
		}
		if m.viewSec == viewDoctor {
			filter := ks(1, "f Problems", "f Problems")
			if m.doctorProblems {
				filter = ks(1, "f All Checks", "f All")
			}
			return []hk{sel, sec, filter, k(1, "r Refresh"), tab, help, quit}
		}
		return []hk{sel, sec, k(1, "r Refresh"), tab, help, quit}
	case modeHost:
		ctrlPrio := 4
		if m.controlErr != "" || (m.control != nil && app.ControlSummary(m.control) != "") {
			ctrlPrio = 1
		}
		return []hk{k(0, "↑↓ Scroll"), sec, k(1, "r Refresh"), k(2, "PgUp/PgDn Page"), k(ctrlPrio, "! Controls"), tab, help, quit}
	case modeConfirm:
		if _, fits := m.questionLines(); !fits {
			return []hk{k(0, "Esc Cancel")}
		}
		return []hk{k(0, "y Confirm"), ks(0, "Any other key: Cancel", "Other: Cancel")}
	case modeInput:
		switch m.in.step {
		case stepName, stepUsername:
			return []hk{k(0, "Enter Continue"), k(0, "Esc Cancel")}
		case stepType:
			return []hk{k(1, "↑↓ Type"), k(0, "Enter Choose"), k(0, "Esc Cancel")}
		}
		return []hk{k(0, "Enter Save"), k(0, "Esc Cancel")}
	case modeInfo:
		if m.infoSec == detLive {
			return m.livePageKeys()
		}
		v, _ := app.VMOfName(m.vms, m.infoVM)
		section := k(0, "←→ Section")
		scroll := k(1, "↑↓ Scroll")
		prevVM := ks(2, "< Prev VM", "< Prev")
		nextVM := ks(2, "> Next VM", "> Next")
		if m.infoSec != detOverview {
			out := []hk{scroll, section, prevVM, nextVM, k(2, "PgUp/PgDn Page")}
			if m.infoSec == detSecurity && !ro && canAttest(v) {
				out = append(out, k(1, "t Attest"))
			}
			if m.infoSec == detReach {
				out = append(out, k(2, "v VM Rules"), k(1, "A Net Activity"))
			}
			return append(out, k(1, "a Actions"), k(2, "m Activity"), k(0, "Esc Back"), help)
		}
		if ro {
			return []hk{scroll, section, prevVM, nextVM, k(1, "a Actions"), k(2, "m Activity"), k(0, "Esc Back"), help}
		}
		out := []hk{scroll, section, prevVM, nextVM, k(1, "a Actions")}
		out = append(out, vmKeys(2, 3, app.State(v))...)
		out = appendVMSpecificKeys(append(out, k(4, "c Clone")), v)
		return append(out, k(3, "m Activity"), k(0, "Esc Back"), help)
	case modeLogs:
		return []hk{k(1, "↑↓ Scroll"), k(2, "PgUp/PgDn Page"), k(2, "End Latest"), ks(2, "< Prev VM", "< Prev"), ks(2, "> Next VM", "> Next"), k(0, "←→ Section"), k(0, "Esc Back"), help}
	case modeNet:
		out := []hk{sel, k(0, "←→ Section")}
		switch m.netSec {
		case secRoutes, secForwards, secPeers, secLinks:
			out = append(out, k(1, "Enter Details"))
		}
		if !ro {
			switch m.netSec {
			case secRoutes:
				out = append(out, ks(1, "x Remove Rule", "x Remove"), k(1, "n Connect"))
			case secHost:
				out = append(out, ks(1, "a Allow in Firewall", "a Allow"), ks(1, "d Remove Allowance", "d Remove"))
			case secForwards:
				out = append(out, k(1, "n New"), k(1, "d Close"))
			}
		}
		if m.netSec == secRoutes {
			out = append(out, k(2, "f Show"))
		}
		return append(out, tab, help, quit)
	case modeMessages:
		if m.actDetail != 0 {
			if r, ok := m.openRecord(); ok && m.recordOpens(r) {
				return []hk{ks(0, "Enter Open in Machines", "Enter Open"), k(1, "↑↓ Scroll"), k(0, "Esc Back"), help}
			}
			return []hk{k(1, "↑↓ Scroll"), k(0, "Esc Back"), help}
		}
		keys := []hk{k(1, "↑↓ Select")}
		if len(m.actList()) > 0 {
			keys = append(keys, k(0, "Enter Details"))
		}
		return append(keys, k(1, "f Show"), k(1, "p Project"), k(1, "End Latest"), tab, k(0, "Esc Back"), help)
	case modeSettings:
		if m.setSec == 1 {
			if ro {
				return []hk{k(2, "↑↓ Select"), sec, help, quit}
			}
			enter := "Enter Review"
			if m.controlSel == 0 {
				enter = "Enter Change Scope"
			}
			return []hk{k(1, "↑↓ Select"), k(2, "←→ Section"), k(0, enter), k(3, hintTab), help, quit}
		}
		return []hk{sel, k(0, "Enter Change"), k(2, "m Activity"), k(1, hintTab), help, quit}
	case modeHelp:
		return []hk{k(0, "↑↓ Scroll"), k(1, "PgUp/PgDn Page"), ks(0, "Any other key: Back", "Other: Back")}
	}
	// The Machines list. Every key is named while the window has room; the
	// narrower lines keep the most used ones. "a Actions" opens the menu of
	// everything that fits the selected VM.
	v, ok := m.selected()
	ctrlPrio := 6
	if m.controlErr != "" || (m.control != nil && app.ControlSummary(m.control) != "") {
		ctrlPrio = 1
	}
	if !ok {
		out := []hk{k(1, "←→ Show")}
		if !ro {
			out = append(out, k(0, "n New"))
		}
		return append(out, k(1, "/ Filter"), k(2, "f Forwards"), k(2, "m Activity"), k(ctrlPrio, "! Controls"), k(3, hintTab), help, quit)
	}
	if ro {
		return []hk{sel, k(2, "←→ Show"), k(0, "Enter Details"), k(0, "a Actions"), k(2, "l Log"), k(2, "f Forwards"), k(2, "/ Filter"),
			k(1, "m Activity"), k(ctrlPrio, "! Controls"), tab, help, quit}
	}
	out := []hk{sel, k(5, "←→ Show"), k(0, "Enter Details"), k(0, "a Actions"), k(1, "n New")}
	if sshPortFor(v.HostPorts) != 0 && (app.State(v) == helperipc.StateRunning || app.State(v) == helperipc.StateStopped) {
		out = append(out, k(2, "o "+connectLabel(v)))
	} else if canShell(v) {
		out = append(out, k(2, "O Open Shell"))
	}
	out = append(out, vmKeys(2, 3, app.State(v))...)
	out = appendVMSpecificKeys(append(out, k(4, "c Clone")), v)
	return append(out, k(5, "l Log"), k(6, "f Forwards"), k(2, "/ Filter"),
		k(0, "m Activity"), k(ctrlPrio, "! Controls"), k(6, hintTab), help, quit)
}

// vmKeys are the lifecycle keys of the action table that belong in the key
// line for a VM in state st, Start first and kept longest, then the other
// first-rank actions at priority p1 and the second rank at p2. A key the VM
// cannot take now (Start for a running VM, Stop for a stopped one) is left
// out: the help lists them all.
func vmKeys(p1, p2 int, st string) []hk {
	var out []hk
	for _, a := range vmActions {
		if a.hint == 0 || !a.fits(st) {
			continue
		}
		label, short := a.label, a.short
		if a.key == 'p' && st == helperipc.StatePaused {
			label, short = "Resume", ""
		}
		e := hk{text: string(a.key) + " " + label, prio: p2}
		if short != "" {
			e.short = string(a.key) + " " + short
		}
		switch {
		case a.key == 'b':
			e.prio = 1
		case a.hint == 1:
			e.prio = p1
		}
		out = append(out, e)
	}
	return out
}

func appendVMSpecificKeys(out []hk, v helperipc.VMInfo) []hk {
	out = append(out, hk{text: "R Edit Label", prio: 4})
	if canAttest(v) {
		out = append(out, hk{text: "t Attest", prio: 4})
	}
	return out
}

// The help screen (?): the keys of the screen it was opened from, then the keys
// that work everywhere, as one table. It is short enough to read at a glance
// and scrolls when the window is small.

// helpEntry is one row: the keys, what they do in a word or two, and a short
// description.
type helpEntry struct{ group, keys, action, desc string }

// helpGeneral are the keys that work on every screen.
var helpGeneral = []helpEntry{
	{"General", "1 to 7", "Screens", "Go to a Screen by Its Number"},
	{"General", "!", "Controls", "Host › Controls: Network Block and VM Pause"},
	{"General", "Tab, Shift-Tab", "Next, Previous", "Next or Previous Screen"},
	{"General", "←→, [ ]", "Sections", "Sections of the Current Screen"},
	{"General", "↑↓, j k", "Select", "Move the Selection"},
	{"General", "m", "Activity", "Messages and Results of This Session"},
	{"General", "Esc", "Back", "Close a Page or Clear a Message"},
	{"General", "q", "Quit", "Leave the Dashboard (VMs Keep Running)"},
}

// helpMachineActions are the lifecycle keys, read from the action table so a
// key cannot be in one place and not the other.
func helpMachineActions() []helpEntry {
	var out []helpEntry
	for _, a := range vmActions {
		out = append(out, helpEntry{"Lifecycle", string(a.key), a.label, a.help})
	}
	return out
}

// helpTopics are the keys of each screen, by the name shown in the title.
var helpTopics = map[string][]helpEntry{
	"Home": {
		{"Home", "p", "Project", "Show One Project or All on Inventory, Attention and Activity"},
		{"Home", "Esc", "Back", "After Enter, Go Back to the Previous List"},
		{"Inventory", "Enter", "Open", "List the Resources of the Selected Row"},
		{"Inventory", "i", "Breakdown", "Split the Count Into Its Groups, Then Open One Resource"},
		{"Inventory", "r", "Refresh", "Read the Inventory Again and Verify the Kernels"},
		{"Projects", "Enter", "Open", "Members, Routes and the Check"},
		{"Projects", "o", "Open Directory", "Check a Project by Path"},
		{"Projects", "n", "New", "Create an Empty Project"},
		{"Projects", "d", "Delete", "Delete a Project File, Keeping Its VMs, Policies and Other Files"},
		{"Projects", "r", "Check", "Check Again"},
		{"Project", "p", "Use Project", "Show This Project on Home"},
		{"Project", "n", "New VM", "Create a VM That Joins the Project"},
		{"Project", "a", "Add VM", "Add a Saved VM"},
		{"Project", "c", "Connect", "Let One Member Reach Another on a Port"},
		{"Project", "x", "Disconnect", "Stop One Member From Reaching Another"},
		{"Project", "A", "Review Project Changes", "Review the Changes That Make the Project Match the Policies, Then Accept Them"},
		{"Project", "d", "Remove Member", "Remove a Member, Keeping the VM and Its Policy"},
		{"Project", "R", "Rename", "Rename the Project"},
		{"Project", "D", "Delete Project", "Delete the Project File, Keeping Its VMs, Policies and Other Files"},
		{"Attention", "Enter", "Open", "Go to the Affected Resource"},
		{"Attention", "i", "Affected VMs", "VMs That Use the Selected Image"},
		{"Attention", "f", "Show", "All, Errors, Warnings or Unchecked (From an Earlier Read)"},
		{"Attention", "r", "Recheck", "Read the Inventory Again"},
		{"Activity", "↑↓, PgUp/PgDn", "Select", "Older and Newer Entries"},
		{"Activity", "Enter", "Details", "Time, Result, Target, Projects and Each Step of the Entry"},
		{"Activity", "f", "Show", "All, Problems, Actions, Changes or Messages"},
		{"Activity", "End", "Latest", "Follow the Newest Entry Again"},
		{"Activity", "Enter (Details)", "Open in Machines", "Show the VM of the Entry. Not Available if a Newer VM Has Its Name"},
		{"Activity", "↑↓, PgUp/PgDn (Details)", "Scroll", "A Long Entry. Its Result Stays in View"},
	},
	"Machines": append(append([]helpEntry{
		{"Show", "←→, [ ]", "Active, All, Stopped", "Which Machines the List Shows (Active Is Running and Paused)"},
		{"View", "Enter, i", "Details", "Overview, Live View, Reach, Security, Resources and Logs"},
		{"View", "w", "Live View", "Use, Requests and Console Log of a Running VM While They Change"},
		{"View", "a", "Actions", "Menu of Everything That Fits the Selected VM"},
		{"View", "l", "Console Log", "Recent Console Output of a Running or Stopped VM"},
		{"View", "/", "Filter", "By Label, Hostname, Image, State or Owner (Esc Clears)"},
		{"View", "f", "Forwards", "Background Forwards on the Network Screen"},
	}, helpMachineActions()...), []helpEntry{
		{"Connect", "o", "Open Terminal", "Log In Over SSH in This Terminal. A Stopped VM Starts First"},
		{"Connect", "O", "Open Shell", "A Shell Through the Guest Agent, for a VM Without SSH"},
		{"Manage", "n", "New", "Create a VM. The Form Is Already Filled In"},
		{"Manage", "c", "Clone", "Same Image and Policy, New Empty Storage"},
		{"Manage", "R", "Edit Label", "Change the Label. The Hostname Stays"},
		{"Manage", "P", "Apply Policy File", "Choose a Policy File, Review the Changes, Then Apply"},
		{"Manage", "v", "VM Rules", "What This VM Can Do Now, in Access › VM Rules"},
		{"Manage", "t", "Attest", "Verify Measured Boot of a Running VM"},
	}...),
	"Machine Details": append(append([]helpEntry{
		{"View", "←→, [ ]", "Sections", "Overview, Live View, Reach, Security, Resources and Logs"},
		{"View", "w", "Live View", "Use, Requests and Console Log of a Running VM While They Change"},
		{"View", "↑↓, j k", "Scroll", "Scroll Any Detail Section or Console Logs"},
		{"View", "PgUp/PgDn, Home/End", "Page", "Scroll by Page or Jump to Top or Bottom"},
		{"View", "<, >", "Switch VM", "Previous or Next VM, Same Section"},
		{"View", "End", "Latest", "Newest Console Output (Logs)"},
		{"Manage", "a", "Actions", "Menu of Everything That Fits This VM"},
		{"Reach", "A", "Net Activity", "Open Network Activity Filtered to This VM"},
		{"Connect", "o", "Open Terminal", "Log In Over SSH in This Terminal. A Stopped VM Starts First"},
		{"Connect", "O", "Open Shell", "A Shell Through the Guest Agent, for a VM Without SSH"},
	}, helpMachineActions()...), []helpEntry{
		{"Manage", "c", "Clone", "Same Image and Policy, New Empty Storage"},
		{"Manage", "R", "Edit Label", "Change the Label. The Hostname Stays"},
		{"Manage", "P", "Apply Policy File", "Choose a Policy File, Review the Changes, Then Apply"},
		{"Manage", "v", "VM Rules", "What This VM Can Do Now, in Access › VM Rules"},
		{"Manage", "t", "Attest", "Verify Measured Boot (Security)"},
	}...),
	"Live View": append([]helpEntry{
		{"View", "L", "Layout", "Balanced, Terminal Only, Network Only or Console Log Only"},
		{"View", "+, -", "Divider", "More Room for the Left Side or for the Network"},
		{"View", "←→, [ ]", "Sections", "The Other Sections of This VM"},
		{"View", "<, >", "Switch VM", "Previous or Next VM"},
		{"Network", "↑↓, j k", "Select", "Select a Row. The List Stops and Counts New Rows"},
		{"Network", "Enter", "Details", "What the Result Means, and Allow Read-Only"},
		{"Network", "Home", "Newest", "Show the New Rows and Select the First"},
		{"Network", "Esc", "Clear", "End the Selection. Again: Leave Live View"},
		{"Console Log", "PgUp/PgDn", "Scroll", "Older and Newer Lines"},
		{"Console Log", "End", "Latest", "Follow the Newest Lines Again"},
		{"Manage", "a", "Actions", "Menu of Everything That Fits This VM"},
		{"Terminal", "o", "Open Terminal", "Log In Over SSH, in Place of the Console Log"},
		{"Terminal", "O", "Open Shell", "A Shell Through the Guest Agent, in Place of the Console Log"},
		{"Terminal", "Ctrl-]", "Live View Keys", "The Keys Act on Live View Again. Twice Sends Ctrl-] to the VM"},
		{"Terminal", "Tab", "Use Terminal", "The Keys Go to the Terminal Again"},
		{"Terminal", "Shift-PgUp/PgDn", "Scroll", "Older and Newer Lines While the Keys Go to the Terminal"},
		{"Terminal", "x", "Close Terminal", "Stop the Programs in It (Asks First)"},
	}, helpMachineActions()...),
	"New VM": {
		{"Settings", "↑↓", "Setting", "Choose a Setting, a Group or the Actions"},
		{"Settings", "Enter", "Change", "Change the Setting, Open or Close a Group, or Run the Selected Action"},
		{"Settings", "←→", "Open or Close", "Open or Close a Group. On the Actions, Choose an Action"},
		{"Settings", "v", "Review Policy", "Open the Complete Policy"},
		{"Settings", "p", "Capacity", "Check Memory, Storage and Boot Files on This Host"},
		{"Actions", "c", "Create and Connect", "Create and Start the VM, Then Log In Over SSH in This Terminal"},
		{"Actions", "y", "Create and Start", "Save the VM and Start It"},
		{"Actions", "s", "Save Stopped", "Save the VM, Stopped, When the Settings Are Valid"},
		{"Settings", "Esc", "Cancel", "Leave Without Saving"},
	},
	"Network": {
		{"Routes", "Enter", "Details", "Both Ends, the Port and Why the Route Is Open or Not"},
		{"Routes", "x", "Remove Rule", "Review What Each VM Loses, Then Remove the Rules of the Route"},
		{"Routes", "n", "Connect", "Choose Two VMs and a Port, Review, Then Allow the Route on Both"},
		{"Routes", "f", "Show", "All, Needs Review, Waiting, Remote or Host Forwards"},
		{"Host Access", "a", "Allow in Firewall", "Review Which VMs Request It, Then Allow the Port or Range"},
		{"Host Access", "d", "Remove Allowance", "Review Which VMs Lose Access, Then Remove the Firewall Rule"},
		{"Forwards", "Enter", "Details", "Local Address, VM Port and State"},
		{"Forwards", "n", "New", "Forward a VM Port to This Host"},
		{"Forwards", "d", "Close", "Close the Selected Forward"},
		{"Peers, Interfaces", "Enter", "Details", "The Selected Paired Host or Host Interface"},
		{"Network Activity", "Enter", "Details", "What the Result Means, With the VM's Rules and Route. A Site Without a Rule Can Get a Read-Only One"},
		{"Network Activity", "f", "Show", "Combine Filters: Blocked and Failed, One VM, or One Destination"},
		{"Network Activity", "x", "Clear", "Clear Active Network Activity Filters"},
		{"Network Activity", "r", "Refresh", "Read Again. Many Blocked Connections Are Expected"},
	},
	"Assets": {
		{"Vaults", "Enter", "Details", "Protection, Usage and Recorded Boot"},
		{"Vaults", "g", "Recovery Keys", "Generate a Private and a Public Recovery Key"},
		{"Vaults", "b", "Back Up", "Save a Stopped Encrypted Vault and Its Encrypted TPM Package"},
		{"Vaults", "v", "Verify Backup", "Check a Backup With the Private Recovery Key. No VM Starts"},
		{"Vaults", "r", "Restore", "Restore a Backup Under Its Original Name (No VM Starts)"},
		{"Vaults", "u", "Upgrade", "Let the Vault Open With the New Kernel, Image and Settings (Press Again to Confirm)"},
		{"Vaults", "B", "Start Previous Boot Once", "Start Once With the Kernel, Image and Settings From Before the Upgrade"},
		{"Images", "r", "New VM", "Open New VM With This Image"},
		{"Images", "s", "Sign", "Sign the Image With the Local Signing Key"},
		{"Images", "p", "Review Unusable", "Review, Then Remove, Every Image That Cannot Start"},
		{"Images", "d", "Remove", "Remove the Image"},
		{"Vaults, Disks", "d", "Remove", "Remove Permanently (Asks for the VM Name)"},
	},
	"Access": {
		{"VM Rules", "Enter", "Details", "The VM's Reach Details in Machines"},
		{"VM Rules", "P", "Apply Policy File", "Choose a Policy File, Review the Changes, Then Apply"},
		{"VM Rules", "P", "Compare With File", "Read-Only Mode: How a Policy File Differs From the VM's Policy"},
		{"VM Rules", "s", "Save Policy As", "Save the VM's Rules as a New Personal Policy File"},
		{"VM Rules", "o", "Show Routes", "The VM's Routes in Network"},
		{"Policy Files", "Enter", "View File", "Path, Hostname in the File and Rules in Plain Words"},
		{"Policy Files", "a", "Apply to VM", "Choose a VM, Review the Changes, Then Apply. The File Stays As It Is"},
		{"Policy Files", "a", "Compare With VM", "Read-Only Mode: How the File Differs From a VM's Policy"},
		{"Policy Files", "n", "New File", "File Name, Then Level of Internet Access"},
		{"Policy Files", "e", "Edit File", "Open the File in the Text Editor ($EDITOR). Changes No VM. A Read-Only File Offers a Personal Copy"},
		{"Policy Files", "c", "Copy File", "Save the Same Settings Under a New File Name"},
		{"Policy Files", "r", "New VM", "Open New VM With This File as Its Template"},
		{"Policy Files", "PgUp/PgDn", "Scroll", "Scroll an Open Policy or Secret"},
		{"Secrets", "Enter", "Open", "Details of the Selected Secret"},
		{"Secrets", "n", "New Secret", "General, API Key or Login"},
		{"Secrets", "e", "Change Value", "Replace the Stored Value"},
		{"Secrets", "u", "Used By", "The VMs Whose Policies Name the Open Secret"},
		{"Secrets", "d", "Remove", "Remove the Open Secret"},
	},
	"Host": {
		{"Overview", "↑↓, PgUp/PgDn", "Scroll", "Scroll When the Panels Do Not Fit"},
		{"Overview", "r", "Refresh", "Read Host Hardware and VM Usage Again"},
		{"GPUs", "t", "Take for VMs", "Take the GPU From the Host for VMs. The Desktop Can Stop"},
		{"GPUs", "g", "Give Back to Host", "Return the GPU to the Host"},
		{"Doctor", "f", "Show", "Toggle Between All Checks and Warnings or Errors Only"},
		{"Doctor", "r", "Refresh", "Run the Host Checks Again"},
		{"Controls", "Enter", "Review", "Review the Selected Action Before Confirming"},
		{"Controls", "Enter", "Change Scope", "Whole Host Requires Root"},
		{"Controls", "y", "Apply", "Apply the Reviewed Action"},
		{"Controls", "Other Key", "Cancel", "Change Nothing"},
	},
	"Settings": {
		{"Settings", "Enter", "Change", "Choose a Value From the List"},
		{"Settings", "u", "Resume Editing", "End Read-Only After Inactivity"},
	},
}

// helpTopic names the help that fits the screen help was opened from.
func (m *dashModel) helpTopic() string {
	switch m.helpBack {
	case modeInfo, modeLogs:
		if m.helpBack == modeInfo && m.infoSec == detLive {
			return "Live View"
		}
		return "Machine Details"
	case modeLaunch:
		return "New VM"
	}
	return screenNames[m.screenOf(m.helpBack)]
}

// helpRows are the rows of the current help: the screen's keys, then the
// general ones.
func (m *dashModel) helpRows() []helpEntry {
	return append(append([]helpEntry(nil), helpTopics[m.helpTopic()]...), helpGeneral...)
}

// openHelp shows the help for the screen it is called on.
func (m *dashModel) openHelp(back dashMode) {
	m.mode, m.helpBack, m.helpTop = modeHelp, back, 0
}

// helpKey scrolls the help; any other key closes it.
func (m *dashModel) helpKey(k dashKey) *app.DashAction {
	n := len(m.helpRows())
	switch k.code {
	case keyUp:
		m.helpTop--
	case keyDown:
		m.helpTop++
	case keyPgUp:
		m.helpTop -= 10
	case keyPgDn:
		m.helpTop += 10
	case keyHome:
		m.helpTop = 0
	case keyEnd:
		m.helpTop = n
	default:
		m.mode, m.helpBack = m.helpBack, modeList
		return nil
	}
	m.helpTop = max(0, min(m.helpTop, n-1))
	return nil
}

// helpScreen draws the help as a table, with each group named once.
func (m *dashModel) helpScreen(w, room int) []string {
	rows := m.helpRows()
	cols := []tcol{{head: "GROUP"}, {head: "KEY"}, {head: "ACTION"}, {head: "DESCRIPTION", last: true}}
	// The title, a blank row and the table's two heading rows come first; a
	// list longer than what is left says, on its last line, which rows show.
	visible := max(room-4, 1)
	more := len(rows) > visible
	if more {
		visible = max(room-5, 1)
	}
	top := max(0, min(m.helpTop, len(rows)-visible))
	m.helpTop = top
	end := min(top+visible, len(rows))
	head := m.fit([]seg{{" Keys for " + m.helpTopic(), term.AnsiDim}}, w, false, "")
	var cells [][]tcell
	for i := top; i < end; i++ {
		e := rows[i]
		g := e.group
		if i > top && rows[i-1].group == g {
			g = ""
		}
		style := term.AnsiBold
		if dangerLabel(e.action) {
			style = term.AnsiRed
		}
		cells = append(cells, []tcell{{g, term.AnsiBrightBlue}, {e.keys, term.AnsiBold + term.AnsiBrightCyan}, {e.action, style}, {e.desc, ""}})
	}
	out := append([]string{head, ""}, m.table(cols, cells, -1, w, room-2)...)
	if more {
		for len(out) < room-1 {
			out = append(out, "")
		}
		out = append(out, m.fit([]seg{{fmt.Sprintf(" Rows %d to %d of %d", top+1, end, len(rows)), term.AnsiDim}}, w, false, ""))
	}
	return out
}

// footerLine renders the bottom key-hint bar on surfChrome when themed (with
// restrained inset keycaps) and records exact clickable cell spans in m.keyHits
// so mouse clicks always match what was drawn and never trigger clipped entries.
func (m *dashModel) footerLine(w int) string {
	line := m.keyHint(w)
	themed := m.themeOn()
	build := func(paddedCaps bool) ([]seg, []hitSpan, int) {
		segs := []seg{{" ", ""}}
		var hits []hitSpan
		at := 1
		for i, e := range strings.Split(line, "  ") {
			if e == "" {
				continue
			}
			if i > 0 {
				segs = append(segs, seg{"  ", ""})
				at += 2
			}
			start := at
			key, label := cutEntry(e)
			if label == "" || strings.HasSuffix(key, ":") || key == "Any" {
				tw := textCells(e)
				segs = append(segs, seg{e, ""})
				at += tw
				if at <= w {
					hits = append(hits, hitSpan{start: start, end: at, entry: e})
				}
				continue
			}
			style := ""
			if dangerLabel(label) {
				style = term.AnsiRed
			}
			keyTok := key
			keyStyle := term.AnsiBold + term.AnsiBrightCyan
			if themed {
				if paddedCaps {
					keyTok = " " + key + " "
				}
				if dangerLabel(label) {
					keyStyle = stPillInset + term.AnsiBold + term.AnsiRed
				} else {
					keyStyle = stPillInset + term.AnsiBold + term.AnsiBrightCyan
				}
			}
			kw := textCells(keyTok)
			lw := textCells(" " + label)
			segs = append(segs, seg{keyTok, keyStyle}, seg{" " + label, style})
			at += kw + lw
			if at <= w {
				hits = append(hits, hitSpan{start: start, end: at, entry: e})
			}
		}
		return segs, hits, at
	}
	segs, hits, total := build(true)
	if themed && total > w {
		segs, hits, _ = build(false)
	}
	m.keyHits = hits
	if themed {
		return m.fitSurface(segs, w, true, surfChrome)
	}
	return m.fit(segs, w, false, "")
}

// cutEntry splits an entry of the key line into its key and its label. A key
// that is pressed after Ctrl-] belongs to the key.
func cutEntry(entry string) (key, label string) {
	key, label, _ = strings.Cut(entry, " ")
	if second, rest, ok := strings.Cut(label, " "); key == "Ctrl-]" && ok && len(second) == 1 {
		return key + " " + second, rest
	}
	return key, label
}

// keySegs draws the key line: each key bold and light, its action in the
// normal colour, so the keys can be found at a glance. Entries are separated
// by two spaces (cutEntry). Actions that delete
// or turn something off are red.
func (m *dashModel) keySegs(line string) []seg {
	segs := []seg{{" ", ""}}
	for i, e := range strings.Split(line, "  ") {
		if e == "" {
			continue
		}
		if i > 0 {
			segs = append(segs, seg{"  ", ""})
		}
		key, label := cutEntry(e)
		if label == "" || strings.HasSuffix(key, ":") || key == "Any" {
			// "Any key: Back" style entries have no separate key.
			segs = append(segs, seg{e, ""})
			continue
		}
		style := ""
		if dangerLabel(label) {
			style = term.AnsiRed
		}
		segs = append(segs, seg{key, term.AnsiBold + term.AnsiBrightCyan}, seg{" " + label, style})
	}
	return segs
}

// dangerWords start the label of every action that cannot be undone or that
// takes something away. The help table and the key line draw such a label in
// red. Actions and menu entries also carry their own flag (confirmDanger,
// danger), and a test holds the two to the same words.
var dangerWords = []string{"Forget", "Force Stop", "Remove", "Delete", "Prune", "Close", "Deny", "Disconnect"}

// dangerLabel says whether label names an action that cannot be undone or
// that takes something away.
func dangerLabel(label string) bool {
	for _, w := range dangerWords {
		if strings.HasPrefix(label, w) {
			return true
		}
	}
	return false
}
