package dashboard

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"

	"scuro/internal/app"
	"scuro/internal/helperipc"
	"scuro/internal/peer"
	"scuro/internal/term"
)

// The Network screen: who can reach what. Three sections:
//
//	Routes       connections between VMs, joined from both policies (a route
//	             works only when the caller lists it and the callee allows it)
//	Host Access  ports and private ranges VMs ask for, next to what the host
//	             firewall allows
//	Forwards     background forwards from this machine into a VM
//
// Reading it needs no privilege beyond the daemon's owner checks (the firewall
// settings file is world-readable). Changing the firewall leaves the dashboard
// for the normal sudo prompt, the same code path as `scuro firewall`.

// Local operations: not daemon requests. The loop runs them itself.
const (
	opFirewallState = "dashboard-firewall"      // read the firewall settings
	opFirewallEdit  = "dashboard-firewall-edit" // change them (asks for sudo)
	opForwardStop   = "dashboard-forward-stop"  // close a background forward
	opPeerList      = "dashboard-peers"         // read the paired hosts
)

// Sections of the Network screen.
const (
	secRoutes = iota
	secHost
	secForwards
	secPeers
	secLinks
	numNetSections
)

func (m *dashModel) hostRows() []app.HostRow { return app.BuildHostRows(m.net, m.fw) }

// netCount is the number of rows in the current section.
func (m *dashModel) netCount() int {
	switch m.netSec {
	case secRoutes:
		return len(m.routeRows())
	case secHost:
		return len(m.hostRows())
	case secPeers:
		return len(m.peers)
	case secLinks:
		if m.host == nil {
			return 0
		}
		return len(m.host.Links)
	}
	return len(m.fwds)
}

// netKey handles keys on the Network screen.
func (m *dashModel) netKey(k dashKey) *app.DashAction {
	n := m.netCount()
	sel := &m.netSel[m.netSec]
	k, handled, act := m.globalKey(k)
	if handled {
		return act
	}
	switch k.code {
	case keyUp, keyDown, keyPgUp, keyPgDn, keyHome, keyEnd:
		moveSel(sel, n, k.code)
	case keyEnter:
		switch m.netSec {
		case secRoutes:
			return m.routeDetail()
		case secForwards:
			return m.forwardDetail()
		case secPeers:
			return m.peerDetail()
		case secLinks:
			return m.linkDetail()
		}
	case keyRune:
		switch k.r {
		case 'x':
			if m.netSec == secRoutes {
				return m.routeRemove()
			}
		case 'f':
			if m.netSec == secRoutes {
				m.routeFilter()
			}
		case 'n':
			switch m.netSec {
			case secForwards:
				return m.forwardNew()
			case secRoutes:
				return m.routeConnect()
			}
		case 'a', 'd':
			switch m.netSec {
			case secHost:
				return m.hostChange(k.r == 'a')
			case secForwards:
				if k.r == 'd' {
					return m.forwardClose()
				}
			}
		}
	}
	return nil
}

// ask opens a yes/no question that returns to the Network screen.
func (m *dashModel) askNet(prompt string, a app.DashAction) {
	m.mode, m.confirm, m.prompt, m.confirmBack, m.promptDanger = modeConfirm, &a, prompt, modeNet, false
}

// hostChange is a (Allow in Firewall) or d (Remove Allowance) on Host
// Access. Each opens a review of who it affects, with Back first; the
// choice is checked again against the data read then, and a change that
// would do nothing, or something other than what was shown, is refused.
func (m *dashModel) hostChange(allow bool) *app.DashAction {
	if !m.mayChange() {
		return nil
	}
	rows := m.hostRows()
	i := m.netSel[secHost]
	switch {
	case m.netErr != "" || !m.netLoaded:
		why := "The network rules are not read yet"
		if m.netErr != "" {
			why = "The network rules cannot be read now: " + m.netErr
		}
		m.say(why+". Nothing was changed", true)
		return nil
	case m.fw == nil && app.FwUnset(m.fwErr):
		m.say("The host firewall is not set up", true)
		return nil
	case m.fw == nil:
		m.say("The host firewall settings cannot be read now. Nothing was changed", true)
		return nil
	case i < 0 || i >= len(rows):
		m.say("Select a host access rule to change", true)
		return nil
	}
	r := rows[i]
	switch {
	case allow && r.Open:
		m.say("The firewall already allows "+hostWhat(r.Kind, r.Target), false)
		return nil
	case !allow && !r.Open:
		m.say("The firewall does not allow "+hostWhat(r.Kind, r.Target), false)
		return nil
	case !allow && len(r.CoveredBy) > 0:
		return m.coveredReview(r)
	}
	return m.firewallReview(allow, r.Kind, r.Target)
}

// hostWhat names a host port or a private range.
func hostWhat(kind, target string) string {
	if kind == "Private range" {
		return "the range " + target
	}
	return "port " + target
}

// hostUsers are the shown VMs whose requests the firewall rule target
// allows: the exact request, or one the range holds.
func (m *dashModel) hostUsers(kind, target string) []string {
	var out []string
	for _, r := range m.hostRows() {
		if r.VM == "-" || r.Kind != kind {
			continue
		}
		if r.Target == target || slices.Contains(r.CoveredBy, target) {
			out = append(out, r.VM+" ("+r.Target+")")
		}
	}
	return out
}

// firewallReview asks about allowing or removing one firewall rule, with the
// VMs it affects.
func (m *dashModel) firewallReview(allow bool, kind, target string) *app.DashAction {
	what := hostWhat(kind, target)
	users := m.hostUsers(kind, target)
	info := []string{"Rule: " + term.Clean(kind) + " " + term.Clean(target)}
	switch {
	case len(users) > 0:
		info = append(info, "Asked for by: "+term.Clean(strings.Join(users, ", ")))
	default:
		info = append(info, "Asked for by: No VM that this account can see")
	}
	info = append(info, "The firewall is shared by every VM on this host. Additional VMs, of other accounts, may be affected.",
		"The change may require your sudo password.")
	verb, title, label := "allow-", "Allow "+what+" in the firewall?", "Allow in Firewall"
	if !allow {
		verb, title, label = "deny-", "Remove the firewall allowance for "+what+"?", "Remove Allowance"
		info = append(info, "VMs that use it lose access. Their policies stay as they are.")
	} else {
		info = append(info, "Only VMs whose policy requests it can use it. The VM policies stay as they are.")
	}
	if kind == "Private range" {
		verb += "internal"
	} else {
		verb += "host-port"
	}
	items := []menuItem{{label: "Back", note: "Change Nothing"}, {label: label, note: "Exactly the Rule Shown", danger: !allow}}
	m.askMenuInfo(title, info, items, 0, modeNet, func(i int) *app.DashAction {
		if i != 1 {
			return nil
		}
		// The same rule, the same users and a firewall still as read.
		if m.netErr != "" || m.fw == nil || !slices.Equal(users, m.hostUsers(kind, target)) || m.firewallHas(kind, target) == allow {
			m.say("Host access changed while the question was open. Nothing was changed", true)
			return nil
		}
		return m.start(&app.DashAction{Req: helperipc.Request{Op: opFirewallEdit}, Argv: []string{verb, target},
			Busy: "changing the firewall", Done: "Updated the firewall", Local: true})
	})
	return nil
}

// firewallHas reports whether the firewall settings hold exactly this rule.
func (m *dashModel) firewallHas(kind, target string) bool {
	if m.fw == nil {
		return false
	}
	if kind == "Private range" {
		return slices.Contains(m.fw.Internal, target)
	}
	return slices.Contains(m.fw.HostPorts, atoiOr(target))
}

func atoiOr(s string) int {
	n, _ := strconv.Atoi(s)
	return n
}

// coveredReview is the removal question for a range that a wider
// firewall range allows: there is no rule of its own to remove. It names
// the wider rule, and offers the review of removing that as a separate
// choice.
func (m *dashModel) coveredReview(r app.HostRow) *app.DashAction {
	info := []string{"Covered by " + strings.Join(r.CoveredBy, ", ") + ": the firewall allows " + r.Target + " through a wider range. It has no separate rule.",
		"Removing " + r.Target + " alone would change nothing."}
	items := []menuItem{{label: "Back", note: "Change Nothing"}}
	for _, c := range r.CoveredBy {
		items = append(items, menuItem{label: "Review " + c, note: "What Removing the Wider Range Affects"})
	}
	m.askMenuInfo("Covered by "+strings.Join(r.CoveredBy, ", "), info, items, 0, modeNet, func(i int) *app.DashAction {
		if i == 0 {
			return nil
		}
		return m.firewallReview(false, r.Kind, r.CoveredBy[i-1])
	})
	return nil
}

// forwardClose asks to stop the selected background forward.
func (m *dashModel) forwardClose() *app.DashAction {
	i := m.netSel[secForwards]
	if i < 0 || i >= len(m.fwds) {
		m.say("Select a background forward to stop", true)
		return nil
	}
	if !m.mayChange() {
		return nil
	}
	f := m.fwds[i]
	m.askNet(fmt.Sprintf("Close the forward to %s port %s? [y/N]", term.Clean(f.Name), term.Clean(f.Port)),
		app.DashAction{Req: helperipc.Request{Op: opForwardStop}, Argv: []string{f.Unit},
			Busy: "closing the forward", Done: "Closed the forward", Local: true})
	return nil
}

// runForwardStop stops one background forward (a systemd user unit).
func runForwardStop(unit string) error {
	if !strings.HasPrefix(unit, "scuro-forward-") || !strings.HasSuffix(unit, ".service") || strings.ContainsAny(unit, " /") {
		return errors.New("not a forward")
	}
	if out, err := exec.Command("/usr/bin/systemctl", "--user", "stop", unit).CombinedOutput(); err != nil {
		return fmt.Errorf("The forward was not closed: %s", strings.TrimSpace(string(out)))
	}
	return nil
}

// tcol is a table column: the heading, how far it may be cut, and the order
// in which narrow windows drop it (0: never).
type tcol struct {
	head string
	drop int
	last bool // takes the room left over
	// mid cuts a value that does not fit in the middle, keeping both ends:
	// for names and versions, whose ends tell rows apart.
	mid bool
}

// clipRunes shortens r to n cells, marking the cut with "…". mid keeps the
// start and the end (sec-g…0-1.4.6); otherwise the start is kept.
func clipRunes(r []rune, n int, mid bool) []rune {
	if runesCells(r) <= n {
		return r
	}
	if n <= 1 {
		return []rune("…")[:max(n, 0)]
	}
	if !mid || n < 5 {
		return append(append([]rune{}, headCells(r, n-1)...), '…')
	}
	tail := (n - 1) / 2
	head := n - 1 - tail
	out := append([]rune{}, headCells(r, head)...)
	out = append(out, '…')
	return append(out, tailCells(r, tail)...)
}

type tcell struct{ text, style string }

// table draws rows under a heading with the same look as the VM list: dim
// bold heading, a rule, the selected row in reverse video. Columns are as wide
// as their content (up to 32); narrow windows drop columns by priority.
func (m *dashModel) table(cols []tcol, rows [][]tcell, sel, w, room int) []string {
	idx := make([]int, len(cols))
	for i := range idx {
		idx[i] = i
	}
	wid := make([]int, len(cols))
	for i, c := range cols {
		wid[i] = textCells(c.head)
		for _, r := range rows {
			wid[i] = max(wid[i], textCells(term.Clean(r[i].text)))
		}
		wid[i] = min(wid[i], 32)
	}
	width := func() int {
		n := 1 + 2*(len(idx)-1)
		for _, i := range idx {
			n += wid[i]
		}
		return n
	}
	for width() > w {
		at := -1
		for k, i := range idx {
			if cols[i].drop > 0 && (at < 0 || cols[i].drop < cols[idx[at]].drop) {
				at = k
			}
		}
		if at < 0 {
			break
		}
		idx = append(idx[:at], idx[at+1:]...)
	}
	// Still too wide with nothing left to drop: narrow the widest column, so
	// its value is cut with a mark instead of the line being cut at the edge.
	for width() > w {
		at := -1
		for _, i := range idx {
			if wid[i] > 4 && (at < 0 || wid[i] > wid[at]) {
				at = i
			}
		}
		if at < 0 {
			break
		}
		wid[at]--
	}
	cell := func(s string, n int, mid bool) string {
		r := clipRunes([]rune(term.Clean(s)), n, mid)
		return string(r) + strings.Repeat(" ", max(n-runesCells(r), 0))
	}
	var head []string
	for _, i := range idx {
		n := wid[i]
		if cols[i].last {
			n = max(n, w-width()+n)
		}
		head = append(head, cell(cols[i].head, n, false))
	}
	lines := []string{
		m.fit([]seg{{" " + strings.Join(head, "  "), term.AnsiBold + term.AnsiBrightBlue}}, w, false, ""),
		m.fit([]seg{{" " + strings.Repeat("─", max(0, w-2)), term.AnsiDim}}, w, false, ""),
	}
	start, body := tableWindow(len(rows), sel, room)
	foot := body < room-2
	for ri := start; ri < len(rows) && len(lines) < 2+body; ri++ {
		segs := []seg{{" ", ""}}
		if ri == sel {
			segs[0] = seg{m.selMarker(), term.AnsiBold + term.AnsiBrightBlue}
		}
		for k, i := range idx {
			n := wid[i]
			if cols[i].last {
				n = max(n, w-width()+n)
			}
			segs = append(segs, seg{cell(rows[ri][i].text, n, cols[i].mid), rows[ri][i].style})
			if k < len(idx)-1 {
				segs = append(segs, seg{"  ", ""})
			}
		}
		whole := ""
		if ri == sel {
			whole = stRev
		}
		lines = append(lines, m.fit(segs, w, true, whole))
	}
	if foot {
		end := min(start+body, len(rows))
		lines = append(lines, m.fit([]seg{{fmt.Sprintf(" Rows %d to %d of %d", start+1, end, len(rows)), term.AnsiDim}}, w, false, ""))
	}
	return lines
}

// tableWindow says which of n rows table shows in room lines: the first one
// and how many there is room for. One line is kept to say so when not all fit.
func tableWindow(n, sel, room int) (start, body int) {
	body = room - 2
	if n > body && body >= 2 {
		body--
	}
	if sel >= body {
		start = sel - body + 1
	}
	return start, body
}

// netScreen draws the Network screen in room lines.
func (m *dashModel) netScreen(w, room int) []string {
	var out []string
	say := func(s, style string) []string {
		return append(out, m.fit([]seg{{" " + s, style}}, w, false, ""))
	}
	if m.netSec == secLinks {
		return m.linkTable(w, room)
	}
	if m.netSec == secPeers {
		return m.peerTable(w, room)
	}
	if m.netSec == secForwards {
		if m.fwdErr != "" && len(m.fwds) == 0 {
			return say("Cannot list forwards: "+m.fwdErr, term.AnsiYellow)
		}
		if len(m.fwds) == 0 {
			msg := "No background forwards."
			if !m.readOnly {
				msg += " Press n to start one."
			}
			return say(msg, term.AnsiDim)
		}
		cols := []tcol{{head: "VM", mid: true}, {head: "PORT"}, {head: "STATE", drop: 2}, {head: "LISTEN"}, {head: "KEY", drop: 1, last: true}}
		var rows [][]tcell
		for _, f := range m.fwds {
			key := "-"
			if f.Key != "" {
				key = f.Key
				if home, err := os.UserHomeDir(); err == nil && strings.HasPrefix(key, home+"/") {
					key = "~" + key[len(home):]
				}
			}
			rows = append(rows, []tcell{{f.Name, term.AnsiBold}, {f.Port, ""}, {app.ForwardState(f.State), term.AnsiGreen}, {f.Listen, ""}, {term.Clean(key), ""}})
		}
		if m.fwdErr != "" { // the list is there, and only the addresses are missing
			return append(m.table(cols, rows, m.netSel[secForwards], w, room-1), say(term.Sentence(m.fwdErr), term.AnsiYellow)...)
		}
		return append(out, m.table(cols, rows, m.netSel[secForwards], w, room)...)
	}
	if m.netErr != "" {
		return say(m.netErr, term.AnsiRed)
	}
	if !m.netLoaded {
		return say(m.loading(), "")
	}
	switch m.netSec {
	case secRoutes:
		rr := m.routeRows()
		if len(rr) == 0 {
			if f := m.routeFilterNote(); f != "" {
				return say("No routes to show ("+f+"). Press f to show others", term.AnsiDim)
			}
			return say("No routes configured", term.AnsiDim)
		}
		cols := []tcol{{head: "FROM", mid: true}, {head: "TO", mid: true}, {head: "TCP PORT"}, {head: "STATUS"}, {head: "DETAILS", drop: 1, last: true}}
		var rows [][]tcell
		for _, r := range rr {
			st := term.AnsiGreen
			switch r.Status {
			case app.StatusAgreed, app.StatusRemote:
				st = term.AnsiCyan
			case app.StatusBlocked, app.StatusUnavailable:
				st = term.AnsiYellow
			}
			rows = append(rows, []tcell{{r.From, term.AnsiBold}, {r.To, term.AnsiBold}, {fmt.Sprint(r.Port), ""}, {r.Status, st}, {r.Note, term.AnsiDim}})
		}
		// The selected route's explanation stays below the list.
		var below []string
		if sel := m.netSel[secRoutes]; sel >= 0 && sel < len(rr) && room >= 8 {
			for i, l := range wrapText(routeExplain(rr[sel]), w-2) {
				if i == 2 {
					break
				}
				below = append(below, m.fit([]seg{{" " + l, term.AnsiDim}}, w, false, ""))
			}
			below = append([]string{""}, below...)
		}
		if f := m.routeFilterNote(); f != "" && room-len(below) > 3 {
			out = append(out, m.fit([]seg{{" Showing " + f, term.AnsiDim}}, w, false, ""))
		}
		out = append(out, m.table(cols, rows, m.netSel[secRoutes], w, room-len(below)-len(out))...)
		for len(out) < room-len(below) {
			out = append(out, "")
		}
		return append(out, below...)
	}
	hr := m.hostRows()
	if len(hr) == 0 {
		return say("No VM asks for host access", term.AnsiDim)
	}
	cols := []tcol{{head: "VM", mid: true}, {head: "ACCESS"}, {head: "FIREWALL", last: true}}
	var rows [][]tcell
	for _, r := range hr {
		fw, st := "Closed", term.AnsiYellow
		switch {
		case m.fw == nil && app.FwUnset(m.fwErr):
			fw = "Not set up"
		case m.fw == nil:
			fw = "Unavailable"
		case r.Open && r.VM == "-":
			fw, st = "Open. No visible VM asks for it", term.AnsiYellow
		case len(r.CoveredBy) > 0:
			fw, st = "Covered by "+strings.Join(r.CoveredBy, ", "), term.AnsiGreen
		case r.Open:
			fw, st = "Open", term.AnsiGreen
		}
		rows = append(rows, []tcell{{r.VM, term.AnsiBold}, {r.Kind + " " + r.Target, ""}, {fw, st}})
	}
	return append(out, m.table(cols, rows, m.netSel[secHost], w, room)...)
}

// The screens, in the order Tab visits them and as the keys 1 to 7 name them.
// Each screen is a group of sections of one kind of thing; Left and Right (or
// [ and ]) move between them. Controls, the host-wide incident controls, is
// the last section of Host, and ! opens it from anywhere.
const (
	screenHome = iota
	screenMachines
	screenNetwork
	screenAssets
	screenAccess
	screenHost
	screenSettings
	numScreens
)

// screenNames are the tab titles.
var screenNames = [numScreens]string{"Home", "Machines", "Network", "Assets", "Access", "Host", "Settings"}

// screenKey is the key that opens screen g: its number.
func screenKey(g int) string { return fmt.Sprint(g + 1) }

// isScreenKey: the key opens a screen (a number) or Controls (!).
func isScreenKey(r rune) bool { return r == '!' || (r >= '1' && int(r-'1') < numScreens) }

// gotoKey opens what a screen key names: screen 1 to 7, or ! for Host ›
// Controls, so the incident controls are one key away from every screen.
func (m *dashModel) gotoKey(r rune) *app.DashAction {
	m.dropBack()
	if r == '!' {
		return m.gotoSection(screenHost, sectionIndex(screenHost, "Controls"))
	}
	return m.gotoScreen(int(r - '1'))
}

// section is one page of a screen: a stable internal key independent of its
// rendered label, the mode that draws it and, for the two modes that hold
// several lists, which list.
type section struct {
	key  string
	name string
	mode dashMode
	sub  int // netSec for modeNet, stSec for modeStorage
}

// screenSections says which sections each screen holds: every section of a
// screen is one kind of thing. The Machines sections (Active, All, Stopped)
// are views of one list and are drawn as a filter, not as tabs (see
// machineFilterSegs).
var screenSections = [numScreens][]section{
	screenHome: {{"inventory", "Inventory", modeInventory, 0}, {"projects", "Projects", modeView, viewProjects}, {"attention", "Attention", modeView, viewAttention},
		{"activity", "Activity", modeMessages, 0}},
	// Active is running and paused VMs: each keeps its own state in the list.
	screenMachines: {{"active", "Active", modeList, listRunning}, {"all", "All", modeList, listAll}, {"stopped", "Stopped", modeList, listStopped}},
	screenNetwork: {{"routes", "Routes", modeNet, secRoutes}, {"host-access", "Host Access", modeNet, secHost}, {"forwards", "Forwards", modeNet, secForwards}, {"peers", "Peers", modeNet, secPeers},
		{"interfaces", "Interfaces", modeNet, secLinks}, {"net-activity", "Network Activity", modeView, viewNetActivity}},
	screenAssets: {{"images", "Images", modeStorage, stImages}, {"kernels", "Kernels", modeStorage, stKernels}, {"vaults", "Vaults", modeStorage, stVaults}, {"disks", "Disks", modeStorage, stDisks}},
	screenAccess: {{"vm-rules", "VM Rules", modeView, viewVMRules}, {"policies", "Policy Files", modePolicies, 0}, {"secrets", "Secrets", modeSecrets, 0}, {"trust", "VM Protections", modeView, viewTrust}},
	screenHost: {{"overview", "Overview", modeHost, 0}, {"gpus", "GPUs", modeStorage, stGPUs}, {"drives", "Drives", modeStorage, stDrives},
		{"doctor", "Doctor", modeView, viewDoctor}, {"controls", "Controls", modeSettings, 1}},
	screenSettings: {{"dashboard", "Dashboard", modeSettings, 0}},
}

// baseMode is the section-level mode a mode belongs to: a page opened from a
// list (one policy, one secret, a question) belongs to the list's section.
func (m *dashModel) baseMode(v dashMode) dashMode {
	switch v {
	case modeConfirm:
		return m.baseMode(m.confirmBack)
	case modeText:
		return m.baseMode(m.text.back)
	case modeMenu:
		return m.baseMode(m.menu.back)
	case modeSecret, modeInput:
		return modeSecrets
	case modePolicy:
		return modePolicies
	case modeLaunch:
		// New VM belongs to the screen it was opened from.
		if m.runBack == modeLaunch {
			return modeList
		}
		return m.baseMode(m.runBack)
	case modeFwdPick:
		return modeNet
	case modeTypeConfirm, modeVault:
		return modeStorage
	case modeHelp:
		return m.baseMode(m.helpBack)
	case modeInfo, modeLogs:
		return modeList
	}
	return v
}

// place finds the screen and section the current mode is on.
func (m *dashModel) place() (screen, sec int) {
	v := m.baseMode(m.mode)
	// A question about a forward or a new VM belongs to the section it was
	// asked from, whatever list was last open.
	sub := -1
	switch v {
	case modeSettings:
		sub = m.setSec
	case modeView:
		sub = m.viewSec
	case modeNet:
		sub = m.netSec
		if m.mode == modeFwdPick || (m.mode == modeConfirm && m.confirmBack == modeFwdPick) {
			sub = secForwards
		}
	case modeList:
		sub = m.listSec
	case modeStorage:
		sub = m.stSec
	}
	for g, secs := range screenSections {
		for i, s := range secs {
			if s.mode == v && (sub < 0 || s.sub == sub) {
				return g, i
			}
		}
	}
	return screenMachines, 0
}

func (m *dashModel) screen() int {
	g, _ := m.place()
	return g
}

// screenOf is the screen a mode belongs to.
func (m *dashModel) screenOf(v dashMode) int {
	saved := m.mode
	m.mode = v
	g := m.screen()
	m.mode = saved
	return g
}

// isScreenMode: the mode is a screen's section (not a page or question
// opened from one), so Left, Right, [ and ] move between sections.
func isScreenMode(v dashMode) bool {
	switch v {
	case modeList, modeNet, modeStorage, modePolicies, modeSecrets, modeHost, modeInventory, modeMessages, modeSettings, modeView:
		return true
	}
	return false
}

// tab handles Tab and Shift-Tab: the next or previous screen.
func (m *dashModel) tab(k dashKey) *app.DashAction {
	m.dropBack()
	d := 1
	if k.code == keyBackTab {
		d = numScreens - 1
	}
	return m.gotoScreen((m.screen() + d) % numScreens)
}

// stepSection moves to the next (d=1) or previous section of this screen.
func (m *dashModel) stepSection(d int) *app.DashAction {
	g, i := m.place()
	n := len(screenSections[g])
	if n <= 1 {
		return nil
	}
	return m.gotoSection(g, (i+d+n)%n)
}

// gotoScreen shows screen g, on the section last used there, and asks for
// the data it needs.
func (m *dashModel) gotoScreen(g int) *app.DashAction {
	if g < 0 || g >= numScreens {
		return nil
	}
	if g == screenMachines && !m.machSec {
		return m.gotoSection(g, machinesSection(m.listSec))
	}
	return m.gotoSection(g, min(m.lastSec[g], len(screenSections[g])-1))
}

// gotoSection shows section i of screen g and asks for its data.
func (m *dashModel) gotoSection(g, i int) *app.DashAction {
	m.status, m.statusE = "", false // a message belongs to the screen it was about
	if m.mode != modeMessages && screenSections[g][i].mode == modeMessages {
		m.msgBack = m.mode
	}
	s := screenSections[g][i]
	m.lastSec[g] = i
	m.machSec = m.machSec || g == screenMachines
	m.mode = s.mode
	switch s.mode {
	case modeSettings:
		m.setSec = s.sub
		if s.sub == 1 {
			return &app.DashAction{Req: helperipc.Request{Op: helperipc.OpControlStatus, All: m.controlAll}}
		}
	case modeNet:
		m.netSec = s.sub
		if s.sub == secPeers {
			return &app.DashAction{Req: helperipc.Request{Op: opPeerList}, Local: true}
		}
		return &app.DashAction{Req: helperipc.Request{Op: helperipc.OpNetwork}}
	case modeStorage:
		m.stSec = s.sub
		return &app.DashAction{Req: helperipc.Request{Op: opStorage}, Local: true}
	case modeSecrets:
		return &app.DashAction{Req: helperipc.Request{Op: helperipc.OpSecretListTyped}}
	case modePolicies:
		return &app.DashAction{Req: helperipc.Request{Op: opPolicyScan}, Local: true}
	case modeHost:
		return m.hostAction()
	case modeInventory:
		return reportAction()
	case modeView:
		m.viewSec = s.sub
		m.projectPath, m.projectDetail = "", nil
		return m.viewAction(s.sub)
	case modeList:
		m.listSec = s.sub
		if m.loaded {
			m.setVMs(m.allVMs)
		} // the section shows its part of the last list at once
		return &app.DashAction{Req: helperipc.Request{Op: helperipc.OpList, All: m.wantAll()}}
	case modeMessages:
		m.actFollow, m.actDetail = true, 0
	}
	return nil
}

// linkTable draws the Interfaces section: the host's physical network links
// (read-only; virtual links such as bridges and VM taps are left out).
func (m *dashModel) linkTable(w, room int) []string {
	if m.host == nil {
		return []string{m.fit([]seg{{" " + m.loading(), ""}}, w, false, "")}
	}
	if len(m.host.Links) == 0 {
		return []string{m.fit([]seg{{" No physical network link found", term.AnsiDim}}, w, false, "")}
	}
	cols := []tcol{{head: "HOST INTERFACE"}, {head: "TYPE"}, {head: "STATE"}, {head: "SPEED"}, {head: "DRIVER", drop: 1, last: true}}
	var rows [][]tcell
	for _, l := range m.host.Links {
		state, style, speed := "Down", term.AnsiYellow, "-"
		if l.Up {
			state, style = "Up", term.AnsiGreen
			if l.Mbps > 0 {
				speed = linkSpeed(l.Mbps)
			}
		}
		rows = append(rows, []tcell{{l.Name, term.AnsiBold}, {l.Kind, ""}, {state, style}, {speed, ""}, {app.Dash(l.Driver), ""}})
	}
	return m.table(cols, rows, m.netSel[secLinks], w, room)
}

// peerTable draws the Peers section: the hosts paired with this one. It is
// read-only; pairing and removing happen on the command line.
func (m *dashModel) peerTable(w, room int) []string {
	say := func(s, style string) []string {
		return []string{m.fit([]seg{{" " + s, style}}, w, false, "")}
	}
	switch {
	case m.peersErr != nil:
		return say("Cannot read the paired hosts: "+term.Clean(m.peersErr.Error()), term.AnsiYellow)
	case !m.peersLoaded:
		return say(m.loading(), "")
	case len(m.peers) == 0:
		return say("No paired hosts.", term.AnsiDim)
	}
	cols := []tcol{{head: "NAME", mid: true}, {head: "REACHED BY", drop: 2}, {head: "ADDRESS"}, {head: "FINGERPRINT", drop: 1}, {head: "PAIRED", drop: 3, last: true}}
	var rows [][]tcell
	for _, p := range m.peers {
		via, addr := "Not set", "-"
		if at, ok := strings.CutPrefix(p.Address, peer.SSHScheme); ok {
			via, addr = "SSH", at
		}
		paired := "-"
		if !p.PairedAt.IsZero() {
			paired = p.PairedAt.Local().Format("2006-01-02")
		}
		rows = append(rows, []tcell{{term.Clean(p.Name), term.AnsiBold}, {via, ""}, {term.Clean(addr), ""}, {peer.Short(p.Fingerprint), ""}, {paired, ""}})
	}
	return m.table(cols, rows, m.netSel[secPeers], w, room)
}
