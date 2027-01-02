package dashboard

import (
	"cmp"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"scuro/internal/app"
	"scuro/internal/helperipc"
	"scuro/internal/policy"
	"scuro/internal/proto"
	"scuro/internal/router"
	"scuro/internal/term"
)

// Access › Network Activity: what the running VMs did with sites outside, and
// what the router refused between VMs, this host and paired hosts. One row is
// one destination with one result. Enter opens it with what it means; f shows
// a part of the list. The router keeps this in memory only, for as long as the
// VM and the service run: it is what was seen, not a log.

// The result of a row, in the words of the CLI's and Desktop's readers.
const (
	resultBlocked = "Blocked" // by the policy, a limit or this host
	resultNoGo    = "Failed"  // allowed, and it did not work
	resultAllowed = "Allowed" // a connection opened
)

func netResultStyle(s string) string {
	switch s {
	case resultBlocked:
		return term.AnsiYellow
	case resultNoGo:
		return term.AnsiRed
	}
	return term.AnsiGreen
}

// netRow is one destination of one VM with one result.
type netRow struct {
	vm, instance string
	dest, host   string
	port         int
	result       string
	reason       string // what happened exactly, "" for an opened connection
	code         router.Cause
	count        uint64
	at           int64 // Unix seconds
	seq          uint64
	what         string // what it means for this VM's policy and routes
	allow        bool   // the daemon can add a read-only rule for it
}

func (r netRow) key() string {
	return r.vm + "\x00" + r.instance + "\x00" + r.dest + "\x00" + r.result + "\x00" + r.reason
}

// siteRow is a row of the router's list of sites.
func siteRow(vm, instance string, e helperipc.NetActivityRow, d *helperipc.VMDetail) netRow {
	r := netRow{vm: vm, instance: instance, host: term.Clean(e.Host), port: e.Port, code: router.Cause(e.Code), count: e.Count,
		at: e.LastSeen.Unix(), seq: e.LastSeq, result: resultBlocked, allow: e.CanAllowRead}
	r.dest = net.JoinHostPort(r.host, strconv.Itoa(e.Port))
	if e.Host == "" {
		r.dest = "Invalid name, port " + strconv.Itoa(e.Port)
	}
	switch router.CauseKind(e.Kind) {
	case router.KindOpened:
		r.result = resultAllowed
	case router.KindFailed:
		r.result = resultNoGo
	}
	if r.result != resultAllowed {
		if r.reason = r.code.Text(); r.reason == "" {
			r.reason = term.Clean(e.Code) // from a newer service
		}
	}
	r.what = explainSite(r.code, r.host, r.port, d)
	return r
}

// allNetRows lists every row, newest first.
func (m *dashModel) allNetRows() []netRow {
	var out []netRow
	for name, d := range m.details {
		out = append(out, m.vmNetRows(name, m.netAct[name], d.Denied, d)...)
	}
	sortNetRows(out)
	return out
}

// vmNetRows are the rows of one VM: a is what the router keeps of its sites
// (nil from an older service), and denied its last refusals. d is its policy,
// or nil when it is not read yet.
func (m *dashModel) vmNetRows(name string, a *helperipc.NetActivity, denied []helperipc.DeniedInfo, d *helperipc.VMDetail) []netRow {
	var out []netRow
	if a != nil {
		for _, e := range a.Entries {
			out = append(out, siteRow(name, a.Instance, e, d))
		}
	}
	// The short list of recent refusals has the routes and the ports of
	// this host too. Its sites are in the list above already, unless the
	// service is older and has only this one.
	routes := m.routesOf(name)
	at := map[string]int{}
	for _, x := range denied {
		if a != nil && (x.Kind == "egress" || x.Kind == "inspection") {
			continue
		}
		x.Dest, x.Reason = term.Clean(x.Dest), term.Clean(x.Reason)
		k := x.Dest + "\x00" + x.Reason
		if i, ok := at[k]; ok {
			out[i].count++
			out[i].at = max(out[i].at, x.At)
			continue
		}
		at[k] = len(out)
		r := netRow{vm: name, dest: x.Dest, result: resultBlocked, reason: x.Reason, count: 1, at: x.At,
			what: explainDenial(x, d, name, routes, m.netLoaded)}
		r.host, r.port = splitDest(x.Dest)
		switch x.Code {
		case proto.CodeResolveFailed, proto.CodeConnectFailed, proto.CodeServiceUnavailable, proto.CodeUnconfirmed:
			r.result = resultNoGo
		}
		out = append(out, r)
	}
	return out
}

func sortNetRows(rs []netRow) {
	slices.SortFunc(rs, func(x, y netRow) int {
		if c := cmp.Compare(y.at, x.at); c != 0 {
			return c
		}
		if c := cmp.Compare(x.vm, y.vm); c != 0 {
			return c
		}
		if c := cmp.Compare(y.seq, x.seq); c != 0 {
			return c
		}
		return cmp.Compare(x.key(), y.key())
	})
}

// netRows are the rows that the filter shows.
func (m *dashModel) netRows() []netRow {
	return slices.DeleteFunc(m.allNetRows(), func(r netRow) bool {
		return m.actVM != "" && r.vm != m.actVM || m.actDest != "" && r.dest != m.actDest || m.actStopped && r.result == resultAllowed
	})
}

func netRowKeys(rs []netRow) []string { return keysOf(rs, netRow.key) }

// netCounts counts rows by result: "5 Blocked · 1 Failed · 3 Allowed".
func netCounts(rs []netRow) string {
	n := map[string]int{}
	for _, r := range rs {
		n[r.result]++
	}
	var out []string
	for _, k := range []string{resultBlocked, resultNoGo, resultAllowed} {
		if n[k] > 0 {
			out = append(out, strconv.Itoa(n[k])+" "+k)
		}
	}
	return strings.Join(out, " · ")
}

// netFilterNote lists all active filter constraints.
func (m *dashModel) netFilterNote() string {
	var parts []string
	if m.actStopped {
		parts = append(parts, "Blocked & Failed")
	}
	if m.actVM != "" {
		parts = append(parts, "VM: "+term.Clean(m.actVM))
	}
	if m.actDest != "" {
		parts = append(parts, "Destination: "+term.Clean(m.actDest))
	}
	return strings.Join(parts, " · ")
}

func (m *dashModel) netFilterChipLine(w int, suffix string) string {
	// Reserve room for actionable controls ("x Clear" + optional zero-match
	// explanation) before truncating long filter values like destinations.
	action := "x Clear"
	if suffix != "" && (strings.HasPrefix(suffix, "0 matches") || strings.HasPrefix(suffix, "VM is stopped")) {
		action = suffix + " · " + action
		suffix = ""
	}
	segs := []seg{{" Filters ", term.AnsiDim}}
	used := textCells(" Filters ")
	tailNeed := textCells(action) + 1
	addChip := func(text, style string) {
		pad := 3 // "[text] " or " text  "
		avail := w - used - tailNeed - pad
		if avail < 6 {
			return
		}
		if textCells(text) > avail {
			text = string(clipRunes([]rune(text), avail, true))
		}
		if m.themeOn() {
			segs = append(segs, seg{" " + text + " ", stPillInset + style}, seg{" ", ""})
		} else {
			segs = append(segs, seg{"[" + text + "]", style}, seg{" ", ""})
		}
		used += textCells(text) + pad
	}
	if m.actStopped {
		addChip("Blocked & Failed", term.AnsiYellow)
	}
	if m.actVM != "" {
		addChip("VM: "+term.Clean(m.actVM), term.AnsiBrightCyan)
	}
	if m.actDest != "" {
		addChip("Destination: "+term.Clean(m.actDest), term.AnsiBrightCyan)
	}
	segs = append(segs, seg{action, term.AnsiDim})
	used += textCells(action)
	if suffix != "" && used+3+textCells(suffix) <= w {
		segs = append(segs, seg{" · " + suffix, term.AnsiDim})
	}
	if m.themeOn() {
		return m.fitSurface(ellipsis(segs, w), w, true, surfCanvas)
	}
	return m.fit(ellipsis(segs, w), w, false, "")
}

// netNotes are the lines about whole VMs: connections blocked before their
// destination was checked, rows that had to go, and what could not be read.
func (m *dashModel) netNotes() []string {
	var out []string
	if n := m.detailsMissing; n > 0 {
		out = append(out, fmt.Sprintf("Cannot read %d %s. Press r to retry", n, term.Plural(n, "VM", "VMs")))
	}
	if m.netActOld {
		out = append(out, "The running Scuro service is older than this dashboard. It records only what was blocked or failed")
	}
	if m.actDest != "" {
		return out
	}
	names := make([]string, 0, len(m.netAct))
	for n := range m.netAct {
		if m.actVM == "" || n == m.actVM {
			names = append(names, n)
		}
	}
	sort.Strings(names)
	for _, n := range names {
		for _, t := range activityNotes(m.netAct[n]) {
			out = append(out, term.Clean(n)+": "+t)
		}
	}
	return out
}

// activityNotes are the facts of one VM that have no row.
func activityNotes(a *helperipc.NetActivity) []string {
	var out, parts []string
	for _, e := range []struct {
		cause router.Cause
		count uint64
	}{
		{router.TooManyStreams, a.Events.TooManyStreams},
		{router.RateLimited, a.Events.RateLimited},
		{router.Malformed, a.Events.Malformed},
	} {
		if e.count > 0 {
			parts = append(parts, e.cause.Text()+" "+strconv.FormatUint(e.count, 10))
		}
	}
	if len(parts) > 0 {
		out = append(out, "Also blocked: "+strings.Join(parts, " · "))
	}
	if a.Dropped > 0 {
		out = append(out, fmt.Sprintf("The list was full. %d older %s removed", a.Dropped, term.Plural(int(min(a.Dropped, 2)), "row was", "rows were")))
	}
	return out
}

// netActivityScreen draws the section in room lines.
func (m *dashModel) netActivityScreen(w, room int) []string {
	line := func(s, style string) string { return m.fit(ellipsis([]seg{{" " + s, style}}, w), w, false, "") }
	switch {
	case m.detailsErr != "":
		return []string{line(m.detailsErr, term.AnsiYellow)}
	case m.details == nil:
		return []string{line(m.loading(), "")}
	}
	notes := m.netNotes()
	// Notes never push the list off the screen.
	if most := max(room/4, 1); len(notes) > most {
		notes = append(notes[:most-1:most-1], fmt.Sprintf("%d more notes. Show one VM to see its notes", len(notes)-most+1))
	}
	var top []string
	for _, n := range notes {
		top = append(top, line(n, term.AnsiYellow))
	}
	rs := m.netRows()
	if len(rs) == 0 {
		switch f := m.netFilterNote(); {
		case f != "":
			suffix := "0 matches"
			if m.actVM != "" {
				if v, ok := app.VMOfName(m.allVMs, m.actVM); ok && app.State(v) == helperipc.StateStopped {
					suffix = "VM is stopped"
				}
			}
			return append(top, m.netFilterChipLine(w, suffix))
		case m.detailsMissing > 0:
			return top
		}
		return append(top, line("No network activity seen from running VMs", term.AnsiDim))
	}
	about := "Counted since each VM or the Scuro service started"
	if m.netFilterNote() != "" {
		top = append(top, m.netFilterChipLine(w, about))
	} else {
		top = append(top, line(about, term.AnsiDim))
	}
	if room <= len(top)+1 { // no room for a heading and a row
		return top[:min(len(top), max(room, 0))]
	}
	room -= len(top)
	// The table names each result; what the selected one means for the VM's
	// policy and routes is written out in full under it.
	sel := max(min(m.viewSel[viewNetActivity], len(rs)-1), 0)
	var cells [][]tcell
	for _, r := range rs {
		cells = append(cells, []tcell{{m.set.clock(time.Unix(r.at, 0)), term.AnsiDim}, {r.vm, term.AnsiBold}, {r.dest, ""},
			{r.result, netResultStyle(r.result)}, {strconv.FormatUint(r.count, 10), term.AnsiDim}, {r.reason, ""}})
	}
	var why []string
	if s := rs[sel].what; s != "" {
		why = wrapText(s, max(w-2, 20))
	}
	troom := room
	if len(why) > 0 && room-len(why)-1 >= 4 {
		troom = room - len(why) - 1
	} else {
		why = nil
	}
	out := m.table([]tcol{{head: "LAST SEEN", drop: 1}, {head: "VM"}, {head: "DESTINATION", mid: true}, {head: "RESULT"},
		{head: "COUNT", drop: 3}, {head: "REASON", drop: 2, last: true}}, cells, sel, w, troom)
	if len(why) > 0 {
		for len(out) < troom {
			out = append(out, "")
		}
		out = append(out, "")
		for _, l := range why {
			out = append(out, line(l, term.AnsiDim))
		}
	}
	return append(top, out...)
}

// netDetail is Enter on a row: when, how often, why, where to look next, and
// for a site without a rule the way to add one.
func (m *dashModel) netDetail() *app.DashAction {
	rs := m.netRows()
	i := m.viewSel[viewNetActivity]
	if i < 0 || i >= len(rs) {
		return nil
	}
	return m.netDetailFor(rs[i])
}

func (m *dashModel) netDetailFor(r netRow) *app.DashAction {
	info := []infoLine{
		{"VM: " + m.vmShown(r.vm), infoMeta},
		{"Destination: " + r.dest, infoMeta},
		{"Result: " + r.result, infoPlain},
	}
	if r.reason != "" {
		info = append(info, infoLine{"Reason: " + r.reason, infoPlain})
	}
	info = append(info,
		infoLine{"Last seen: " + m.set.clock(time.Unix(r.at, 0)), infoMeta},
		infoLine{"Count: " + strconv.FormatUint(r.count, 10), infoMeta},
	)
	if r.what != "" {
		info = append(info, infoLine{"", infoPlain}, infoLine{r.what, infoWarn})
	}
	back := m.mode
	items := []menuItem{{label: "Back", note: "Return to Network Activity"}}
	if back == modeInfo {
		items[0].note = "Return to Live View"
	}
	allow := r.allow && !m.readOnly
	if allow && back == modeInfo && m.liveNoAllow() != "" {
		info = append(info, infoLine{"", infoPlain}, infoLine{m.liveNoAllow(), infoPlain})
		allow = false
	}
	if allow {
		items = append(items, menuItem{label: "Allow Read-Only", note: "Review a Rule for This Site First"})
	}
	items = append(items, menuItem{label: "View VM Rules", note: "What " + r.vm + " Can Do Now"})
	route := ""
	for _, x := range m.allRoutes() {
		if x.From == r.vm && x.To == r.host && x.Port == r.port {
			route = routeKey(x)
		}
	}
	if route != "" {
		items = append(items, menuItem{label: "View Route", note: r.vm + " → " + r.dest + " in Network"})
	}
	if back == modeInfo {
		items = append(items, menuItem{label: "View in Network Activity", note: "All Connections to " + r.dest})
	} else {
		items = append(items, menuItem{label: "Only This VM", note: "Filter to " + r.vm}, menuItem{label: "Only This Destination", note: "Filter to " + r.dest})
	}
	m.askMenuStyled("Network Activity Details", info, items, 0, back, func(j int) *app.DashAction {
		switch items[j].label {
		case "Allow Read-Only":
			return m.allowReadPreview(r)
		case "View VM Rules":
			return m.openVMRules(r.vm)
		case "View Route":
			act := m.showRoutesOf(r.vm, back)
			for k, x := range m.routeRows() {
				if routeKey(x) == route {
					m.netSel[secRoutes] = k
				}
			}
			return act
		case "View in Network Activity":
			m.pushBack()
			m.showNetOnly("", r.dest, false)
			return m.gotoSection(screenNetwork, sectionIndex(screenNetwork, "net-activity"))
		case "Only This VM":
			m.showNetOnly(r.vm, m.actDest, m.actStopped)
		case "Only This Destination":
			m.showNetOnly(m.actVM, r.dest, m.actStopped)
		}
		return nil
	})
	return nil
}

// showNetOnly sets the filter constraints.
func (m *dashModel) showNetOnly(vm, dest string, stopped bool) {
	m.actVM, m.actDest, m.actStopped, m.viewSel[viewNetActivity] = vm, dest, stopped, 0
}

// netFilter is f on Network Activity. Filters compose instead of replacing each other.
func (m *dashModel) netFilter() {
	rs := m.netRows()
	stoppedLabel, stoppedNote := "Blocked and Failed", "Leave Out What Was Allowed"
	if m.actStopped {
		stoppedLabel, stoppedNote = "Include Allowed", "Show Allowed Connections Too"
	}
	items := []menuItem{
		{label: "All Activity", note: "Clear All Filters"},
		{label: stoppedLabel, note: stoppedNote},
	}
	var vm, dest string
	if i := m.viewSel[viewNetActivity]; i >= 0 && i < len(rs) {
		vm, dest = rs[i].vm, rs[i].dest
		if m.actVM == vm {
			items = append(items, menuItem{label: "All VMs", note: "Clear VM Filter (" + vm + ")"})
		} else {
			items = append(items, menuItem{label: "Only This VM", note: vm})
		}
		if m.actDest == dest {
			items = append(items, menuItem{label: "All Destinations", note: "Clear Destination Filter (" + dest + ")"})
		} else {
			items = append(items, menuItem{label: "Only This Destination", note: dest})
		}
	}
	m.askMenu("Show Which Activity?", items, 0, modeView, func(i int) *app.DashAction {
		switch items[i].label {
		case "All Activity":
			m.showNetOnly("", "", false)
		case "Blocked and Failed":
			m.showNetOnly(m.actVM, m.actDest, true)
		case "Include Allowed":
			m.showNetOnly(m.actVM, m.actDest, false)
		case "Only This VM":
			m.showNetOnly(vm, m.actDest, m.actStopped)
		case "All VMs":
			m.showNetOnly("", m.actDest, m.actStopped)
		case "Only This Destination":
			m.showNetOnly(m.actVM, dest, m.actStopped)
		case "All Destinations":
			m.showNetOnly(m.actVM, "", m.actStopped)
		}
		return nil
	})
}

// allowReadPreview asks the daemon what a read-only rule for the site of r
// changes. The daemon makes the rule, for the boot of the VM that r is from.
func (m *dashModel) allowReadPreview(r netRow) *app.DashAction {
	m.allowSeq++
	m.allowRow = r
	return m.start(&app.DashAction{Req: helperipc.Request{Op: helperipc.OpAllowRead, Name: r.vm, AllowRead: r.dest, ExpectedInstance: r.instance, DryRun: true},
		Argv: []string{m.vmShown(r.vm), strconv.Itoa(m.allowSeq)}, Busy: "checking the rule for " + term.Clean(r.vm)})
}

// allowReadBack returns from Review Read-Only Access to the event's details
// if that exact boot/event is still present; otherwise returns to the list.
func (m *dashModel) allowReadBack(orig netRow) *app.DashAction {
	rows := m.allNetRows
	if m.mode == modeInfo {
		rows = m.allLiveRows
	}
	for _, r := range rows() {
		if r.key() == orig.key() {
			return m.netDetailFor(r)
		}
	}
	m.say("That event is no longer in the list (the VM may have restarted)", false)
	return nil
}

// allowReadPreviewed opens the review of the daemon's preview, unless the
// person has gone elsewhere since.
func (m *dashModel) allowReadPreviewed(r dashResult) *app.DashAction {
	m.finishing = nil // a preview is no action of its own in Activity
	m.busy, m.status, m.statusE = "", "", false
	if len(r.act.Argv) != 2 || r.act.Argv[1] != strconv.Itoa(m.allowSeq) {
		return nil
	}
	req, vm := r.act.Req, r.act.Argv[0]
	switch {
	case r.err != nil:
		m.say("Cannot check the rule for "+term.Clean(vm)+": "+term.Clean(term.ErrText(r.err)), true)
		return nil
	case r.resp.Error != "":
		m.say(term.Clean(r.resp.Error), true)
		return nil
	case r.resp.Apply == nil || r.resp.Apply.Base == "":
		m.say("The daemon did not return a preview of the change. Nothing was changed", true)
		return nil
	}
	back := m.mode
	if !(back == modeView && m.viewSec == viewNetActivity || back == modeInfo && m.infoSec == detLive && m.infoVM == req.Name) {
		return nil
	}
	a := r.resp.Apply
	saveOnly := len(a.Changes) == 0 && len(a.SavedChanges) > 0
	// The question names the site, the access and for how long. note says why
	// it is not both now and later.
	when, note, action := "now and on future starts", "", "Allow Read-Only"
	switch {
	case saveOnly:
		when, note, action = "on future starts", "The running VM already has this rule.", "Save for Next Start"
	case a.LiveOnly:
		when, note = "until this VM stops", "It cannot be saved for the next start, because this VM does not use a saved policy of its owner."
	case len(a.SavedChanges) == 0:
		when, note = "now", "The policy for the next start already allows it."
	}
	info := []infoLine{
		{"Allow read-only access to " + req.AllowRead + " " + when + "?", infoHeading},
		{"VM: " + vm, infoMeta},
	}
	if note != "" {
		info = append(info, infoLine{note, infoPlain})
	}
	info = append(info, infoLine{"", infoPlain})
	items := []menuItem{{label: "Back", note: "Return to Event Details"}}
	if len(a.Changes) == 0 && !saveOnly {
		info = []infoLine{{"VM: " + vm, infoMeta}, {"Site: " + req.AllowRead, infoMeta}, {"", infoPlain},
			{"The policy of this VM already allows this. There is nothing to change.", infoPlain}}
	} else {
		if len(a.Changes) > 0 {
			info = append(info, infoLine{"Changes:", infoHeading})
			for _, c := range a.Changes {
				info = append(info, infoLine{"  " + term.Clean(c), infoPlain})
			}
		}
		if !slices.Equal(a.SavedChanges, a.Changes) {
			info = append(info, savedChangeStyled(a)...)
		}
		info = append(info,
			infoLine{"", infoPlain},
			infoLine{"Adds access: the VM can then read this site. Its requests still send their addresses and headers to the site.", infoWarn},
		)
		items = append(items, menuItem{label: action, note: "Exactly the Changes Shown"})
	}
	orig := m.allowRow
	m.askMenuStyled("Review Read-Only Access", info, items, 0, back, func(i int) *app.DashAction {
		if i == 0 {
			return m.allowReadBack(orig)
		}
		req.DryRun, req.ApplyBase = false, a.Base
		return m.start(&app.DashAction{Req: req, Argv: []string{vm}, Busy: "allowing " + term.Clean(req.AllowRead) + " for " + term.Clean(vm)})
	})
	m.menu.esc = func() *app.DashAction { return m.allowReadBack(orig) }
	return nil
}

// allowReadOutcome words the answer to the change for the status line and
// Activity, and says whether part of it needs a look.
func (m *dashModel) allowReadOutcome(r dashResult) (string, bool) {
	vm, site := term.Clean(r.act.Argv[0]), term.Clean(r.act.Req.AllowRead)
	name, a := r.act.Req.Name, r.resp.Apply
	if a != nil && a.SaveFailed && !a.LiveOnly {
		if v, ok := app.VMOfName(m.allVMs, name); ok {
			if m.polPending == nil {
				m.polPending = map[string]polPending{}
			}
			m.polPending[name] = polPending{def: v.Definition, inst: v.Instance}
		}
		return "Partial: " + vm + " can read " + site + " now, and the rule was not saved for the next start. Choose Allow Read-Only again to retry the save", true
	}
	if p, ok := m.polPending[name]; ok && p.text == nil {
		delete(m.polPending, name) // it was only this kind of rule that was not saved
	}
	switch {
	case a != nil && a.LiveOnly:
		return "Rule applied. " + vm + " can read " + site + " until it stops. Retry the request", false
	case a != nil && len(a.Changes) == 0:
		return "Saved read-only access to " + site + " for the next start of " + vm, false
	}
	return "Rule applied. " + vm + " can read " + site + " now. Retry the request", false
}

// explainSite says what a result means for this VM: which rule is missing,
// which limit was reached, or what did not work. "" when there is nothing to
// add to the reason, or when the policy d is not known yet.
func explainSite(code router.Cause, host string, port int, d *helperipc.VMDetail) string {
	if d == nil {
		return ""
	}
	rules := egressRules(d.Egress)
	var rule *egressRule
	for i := range rules {
		if rules[i].dest == host {
			rule = &rules[i]
		}
	}
	named := host
	if _, err := netip.ParseAddr(host); rule == nil && err != nil && !strings.HasSuffix(host, policy.VMDomain) {
		// A rule for any public site covers every name, never an address.
		if i := slices.IndexFunc(rules, func(r egressRule) bool { return r.dest == policy.AnyHost }); i >= 0 {
			rule, named = &rules[i], "any public site"
		}
	}
	switch code {
	case router.Opened:
		return "A connection opened. This does not say what the site answered."
	case router.NoRule, router.PortNotInRule, router.AddressNotAllowed, router.NameNotAllowed:
		switch {
		case host == "":
			return "The VM asked for something that is not a valid name or address."
		case len(rules) == 0:
			return "The policy allows no internet access."
		case rule != nil && !rule.hasPort(port):
			return fmt.Sprintf("The policy allows %s on port %s, not on port %d.", named, strings.ReplaceAll(rule.ports, ",", ", "), port)
		case rule != nil:
			return "The policy allows it now. It was blocked before a change."
		}
		return "No rule of the policy names " + host + "."
	case router.PortBlocked:
		return fmt.Sprintf("Port %d is blocked for every VM, whatever its policy allows.", port)
	case router.ResolvesToBlockedAddress:
		return host + " has a private or local address. A rule for a public name does not allow such an address."
	case router.InspectionOff:
		return "The rule for " + host + " is read-only or swaps a credential. Both need inspection. Inspection is off on this host."
	case router.NetworkingBlocked:
		return "The networking of this VM was blocked in Host › Controls."
	case router.RateLimited:
		return "More new connections than the policy allows (" + d.ConnRate + ")."
	case router.BudgetUsed:
		s := "The byte budget of the policy is spent."
		if d.BudgetResets != "" {
			s += " It resets at: " + d.BudgetResets + "."
		}
		return s
	case router.BudgetUnknown:
		s := "The Scuro service restarted and does not know how much of the byte budget is used."
		if d.BudgetResets != "" {
			s += " The budget resets at: " + d.BudgetResets + "."
		}
		return s
	case router.TooManyStreams:
		return "The VM has as many connections open as one VM may hold."
	case router.Malformed:
		return "The guest sent a request the router could not read."
	case router.NameNotFound:
		return "The policy allows it. This host could not find an address for " + host + "."
	case router.ConnectFailed:
		return "The policy allows it. The site did not accept the connection, or this host has no way to it."
	case router.SiteTLSFailed:
		return "The policy allows it. Scuro could not make a secure connection to " + host + ". Its certificate may not be valid."
	case router.GuestTLSFailed:
		return "The policy allows it. The program in the VM did not accept the certificate of Scuro, or closed the connection."
	case router.PolicyChanged:
		return "A policy change removed this destination while the connection was open."
	case router.RequestLimit:
		if d.InspectRPM > 0 {
			return fmt.Sprintf("More requests to %s than the inspection limit (%d per minute).", host, d.InspectRPM)
		}
		return "More requests to " + host + " than the inspection limit."
	case router.CredentialRefused:
		return "The credential rule for " + host + " refused the request."
	}
	if rule != nil && rule.readOnly {
		return "The rule for " + named + " is read-only. Requests that send data are refused."
	}
	return ""
}
