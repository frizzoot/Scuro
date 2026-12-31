package dashboard

import (
	"fmt"
	"time"

	"scuro/internal/app"
	"scuro/internal/helperipc"
	"scuro/internal/term"
)

// The Inventory section of the Home screen: the summary of `scuro report`
// (one row per kind of resource, with its count), read the same way. Enter on
// a row opens the screen and section that lists that kind.

// opReport is a local operation: read the inventory (see readReport).
const opReport = "dashboard-report"

func reportAction() *app.DashAction {
	return &app.DashAction{Req: helperipc.Request{Op: opReport}, Local: true}
}

// readInventory reads the inventory for the dashboard.
func readInventory(be app.Backend, force bool) (*app.ReportData, error) {
	return app.ReadReport(app.ReportDeps{
		Be:            be,
		Forwards:      app.ListForwards,
		Firewall:      app.LoadFirewall,
		Policies:      func() ([]app.PolFile, []string) { return app.ScanPolicyDirs(app.PolicyDirs()) },
		Now:           time.Now,
		CachedKernels: !force,
	})
}

// inventoryPlace is where each row of the summary leads: a screen and the
// stable key of one of its sections.
var inventoryPlace = map[string]struct {
	screen  int
	section string
}{
	"Machines":      {screenMachines, "all"},
	"Routes":        {screenNetwork, "routes"},
	"Host Access":   {screenNetwork, "host-access"},
	"Forwards":      {screenNetwork, "forwards"},
	"Images":        {screenAssets, "images"},
	"Policies":      {screenAccess, "policies"},
	"Secrets":       {screenAccess, "secrets"},
	"Vaults":        {screenAssets, "vaults"},
	"Disks":         {screenAssets, "disks"},
	"GPUs":          {screenHost, "gpus"},
	"Guest Kernels": {screenAssets, "kernels"},
}

// sectionIndex finds a section of screen g by stable key or label (-1: none).
func sectionIndex(g int, id string) int {
	for i, s := range screenSections[g] {
		if s.key == id || s.name == id {
			return i
		}
	}
	return -1
}

// machinesSection is the index of the Machines section that shows list.
func machinesSection(list int) int {
	for i, s := range screenSections[screenMachines] {
		if s.mode == modeList && s.sub == list {
			return i
		}
	}
	return 0
}

// inventoryRows are the rows shown: the Projects row, then the report's, for
// the project selection (see homeRows).
func (m *dashModel) inventoryRows() []app.ReportLine { return m.homeRows() }

// inventoryScreen draws the section in room lines.
func (m *dashModel) inventoryScreen(w, room int) []string {
	say := func(s, style string) []string { return []string{m.fit([]seg{{" " + s, style}}, w, false, "")} }
	switch {
	case m.rep == nil && m.repErr != "":
		return say(m.repErr+". Press r to retry", term.AnsiYellow)
	case m.rep == nil:
		return say(m.loading(), "")
	case m.scopeGone() != "":
		return say(m.scopeGone(), term.AnsiYellow)
	}
	top := m.freshnessLine(w)
	old := len(top) > 0
	if sum := m.attnSummary(); sum != "-" {
		style := term.AnsiYellow
		if m.attnTally()[attnErrors] > 0 {
			style = term.AnsiRed
		}
		if old {
			style = term.AnsiDim
		}
		top = append(top, m.fit([]seg{{" Attention: " + sum, style}}, w, false, ""))
	}
	rows := m.inventoryRows()
	if len(rows) == 0 {
		return append(top, say(m.loading(), "")...) // the selected project is not read yet
	}
	m.repSel = max(min(m.repSel, len(rows)-1), 0)
	cols := []tcol{{head: "RESOURCE"}, {head: "COUNT"}, {head: "VISIBILITY", drop: 1}, {head: "DETAIL", drop: 2, last: true}}
	var cells [][]tcell
	for _, l := range rows {
		style, detail := "", term.AnsiDim
		switch {
		case !l.Complete:
			style, detail = term.AnsiYellow, term.AnsiYellow
		case l.Count == 0:
			style = term.AnsiDim
		}
		if old {
			style, detail = term.AnsiDim, term.AnsiDim // an older read: no live colours
		}
		cells = append(cells, []tcell{{l.Resource, style}, {l.CountText(), style}, {l.Scope, term.AnsiDim}, {l.Detail, detail}})
	}
	var extra []string // the host limits summary, build notice, and parts not read, when there is room
	if m.rep.Limits != nil {
		extra = append(extra, m.fit([]seg{{" " + formatHostLimitsLine(m.rep.Limits), term.AnsiDim}}, w, false, ""))
	}
	extra = append(extra, m.fit([]seg{{" " + term.Clean(app.BuildNotice(m.rep)), term.AnsiDim}}, w, false, ""))
	for _, miss := range m.rep.Missing {
		extra = append(extra, m.fit([]seg{{" " + term.Clean(miss), term.AnsiYellow}}, w, false, ""))
	}
	// As the table lays out (see table): each column as wide as its widest
	// text up to 32; VISIBILITY is the first to go when the row is too wide.
	wid := make([]int, len(cols))
	for i, c := range cols {
		wid[i] = textCells(c.head)
		for _, r := range cells {
			wid[i] = min(max(wid[i], textCells(term.Clean(r[i].text))), 32)
		}
	}
	dropped := 7+wid[0]+wid[1]+wid[2]+wid[3] > w
	detailRoom := w - 7 - wid[0] - wid[1] - wid[2]
	if dropped {
		detailRoom += wid[2] + 2
	}
	ctx := inventoryContext(rows[m.repSel], min(detailRoom, 32), dropped)
	ctxNeed := 0
	for _, c := range ctx {
		ctxNeed += len(wrapText(term.Clean(c), max(w-2, 10)))
	}
	if ctxNeed > 0 {
		ctxNeed++ // separator row before context lines
	}
	// Show a compact 2-line summary strip only when space permits without
	// hiding selected-row details, incomplete inventory notices, or rows.
	if !old && w >= 76 && len(rows)+2+len(top)+len(extra)+ctxNeed+3 <= room {
		if strip := m.homeSummaryStrip(w); len(strip) > 0 {
			top = append(top, strip...)
			top = append(top, "")
		}
	}
	room -= len(top)
	table := func(room int) []string {
		out := m.table(cols, cells, m.repSel, w, room)
		for _, l := range extra {
			if len(out) < room {
				out = append(out, l)
			}
		}
		return out
	}
	return append(top, m.withLines(w, room, ctx, table)...)
}

// homeSummaryStrip draws four compact two-line summary tiles for Home ›
// Inventory, respecting the active project scope without conflating project
// totals with host-wide limits.
func (m *dashModel) homeSummaryStrip(w int) []string {
	if m.rep == nil {
		return nil
	}
	var run, pau, stop int
	var vms []helperipc.VMInfo
	if m.scope.path != "" {
		if p, ok := m.scopeProject(); ok {
			for _, v := range m.rep.VMs {
				if p.IsVMMember(v.Name) {
					vms = append(vms, v)
				}
			}
		}
	} else {
		vms = m.rep.VMs
	}
	for _, v := range vms {
		switch app.State(v) {
		case helperipc.StatePaused:
			pau++
		case helperipc.StateStopped:
			stop++
		default:
			run++
		}
	}
	runVal := fmt.Sprintf("%d running", run)
	runLbl := fmt.Sprintf("%d %s total", len(vms), term.Plural(len(vms), "VM", "VMs"))
	if pau > 0 {
		runLbl = fmt.Sprintf("%d paused", pau)
	}
	runSt := term.AnsiDim
	if run > 0 {
		runSt = term.AnsiGreen
	}

	stopVal := fmt.Sprintf("%d stopped", stop)
	stopLbl := "Saved VMs"
	if m.scope.path != "" {
		stopLbl = "In project"
	}

	// Derive Attention status from the complete scoped findings (independent
	// of the user's active Attention filter).
	tally := m.attnTally()
	attnVal := "All clear"
	attnLbl := "Attention"
	attnSt := term.AnsiGreen
	switch {
	case tally[attnErrors] > 0:
		attnVal = fmt.Sprintf("%d %s", tally[attnErrors], term.Plural(tally[attnErrors], "error", "errors"))
		attnSt = term.AnsiRed
		attnLbl = "Open Attention"
	case tally[attnWarnings] > 0:
		attnVal = fmt.Sprintf("%d %s", tally[attnWarnings], term.Plural(tally[attnWarnings], "warning", "warnings"))
		attnSt = term.AnsiYellow
		attnLbl = "Open Attention"
	case tally[attnUnchecked] > 0:
		attnVal = fmt.Sprintf("%d unchecked", tally[attnUnchecked])
		attnSt = term.AnsiYellow
		attnLbl = "Open Attention"
	}

	projVal := "Unavailable"
	projLbl := "Projects"
	projSt := term.AnsiDim
	if m.scope.path != "" {
		projVal = term.Clean(m.scope.name)
		projSt = term.AnsiBold + term.AnsiBrightWhite
		if p, ok := m.scopeProject(); ok {
			n := len(p.Members)
			projLbl = fmt.Sprintf("%d %s", n, term.Plural(n, "member", "members"))
		} else {
			projLbl = "Selected project"
		}
	} else if m.homeIndexRead {
		projVal = fmt.Sprintf("%d %s", len(m.homeIndex), term.Plural(len(m.homeIndex), "project", "projects"))
		projSt = term.AnsiBold + term.AnsiBrightWhite
		projLbl = "All projects"
	}

	return m.summaryStrip([]summaryTile{
		{value: runVal, valueStyle: runSt, label: runLbl},
		{value: stopVal, valueStyle: term.AnsiDim, label: stopLbl},
		{value: attnVal, valueStyle: attnSt, label: attnLbl},
		{value: projVal, valueStyle: projSt, label: projLbl},
	}, w)
}

// inventoryContext is the text under Inventory about the selected row: why it
// is not complete, its whole detail when the table cuts it, and what its
// count covers when the VISIBILITY column is left out.
func inventoryContext(l app.ReportLine, detailRoom int, dropped bool) []string {
	var out []string
	switch {
	case !l.Complete && l.Problem != "":
		out = append(out, l.Resource+": "+l.Problem)
	case textCells(l.Detail) > detailRoom:
		out = append(out, l.Resource+": "+l.Detail)
	}
	if dropped && scopeMeaning[l.Scope] != "" {
		out = append(out, "Visibility "+scopeMeaning[l.Scope])
	}
	return out
}

// scopeMeaning says what each VISIBILITY value counts.
var scopeMeaning = map[string]string{
	"Own":     "Own: this account's own only",
	"Host":    "Host: the whole host, as every allowed user sees it",
	"Mixed":   "Mixed: host settings next to this account's own requests",
	"Project": "Project: the selected project's own",
}

// inventoryKey handles keys on the Inventory section.
func (m *dashModel) inventoryKey(k dashKey) *app.DashAction {
	n := len(m.inventoryRows())
	k, handled, act := m.globalKey(k)
	if handled {
		return act
	}
	switch k.code {
	case keyUp:
		m.repSel = max(m.repSel-1, 0)
	case keyDown:
		m.repSel = max(min(m.repSel+1, n-1), 0)
	case keyHome, keyPgUp:
		m.repSel = 0
	case keyEnd, keyPgDn:
		m.repSel = max(n-1, 0)
	case keyEnter:
		return m.inventoryOpen()
	case keyRune:
		switch k.r {
		case 'i':
			return m.inventoryBreakdown()
		case 'p':
			return m.chooseScope()
		case 'r':
			return reportAction() // a full read, kernels verified again
		}
	}
	return nil
}

// inventoryOpen goes to the list of the selected kind of resource.
func (m *dashModel) inventoryOpen() *app.DashAction {
	rows := m.inventoryRows()
	if m.repSel < 0 || m.repSel >= len(rows) {
		return nil
	}
	if rows[m.repSel].Resource == "Projects" {
		m.pushBack()
		a := m.gotoSection(screenHome, sectionIndex(screenHome, "Projects"))
		if m.scope.path != "" {
			return m.openProject(m.scope.path)
		}
		return a
	}
	p, ok := inventoryPlace[rows[m.repSel].Resource]
	if !ok {
		return nil
	}
	i := sectionIndex(p.screen, p.section)
	if i < 0 {
		return nil
	}
	m.pushBack()
	return m.gotoSection(p.screen, i)
}
