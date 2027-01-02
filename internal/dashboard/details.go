package dashboard

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"scuro/internal/app"
	"scuro/internal/helperipc"
	"scuro/internal/proto"
	"scuro/internal/router"
	"scuro/internal/term"
)

// The detail screen of one VM has sections, as a screen has: Overview (the
// four panels, dashinfo.go), Live View (live.go), Reach, Security, Resources
// and Logs. Left and
// Right move between them and Up and Down go to the previous or next VM, so
// the same section of two VMs can be compared. Overview stays the summary;
// the other sections show everything, unfolded, and say where each fact
// comes from.

const (
	detOverview = iota
	detLive     // Live View
	detReach
	detSecurity
	detResources
	detLogs // the console log; drawn by modeLogs
	numDetails
)

var detailNames = [numDetails]string{"Overview", "Live View", "Reach", "Security", "Resources", "Logs"}

// attestNote is the outcome of the last attestation of a VM in this session.
type attestNote struct {
	at   time.Time
	ok   bool
	text string
	pid  int // the VM's process then: a restart makes the note stale
}

// detailSec is the section of the detail screen that shows.
func (m *dashModel) detailSec() int {
	if m.headerMode() == modeLogs {
		return detLogs
	}
	return m.infoSec
}

// detailVM is the VM the detail screen is about.
func (m *dashModel) detailVM() string {
	if m.headerMode() == modeLogs {
		return m.logsVM
	}
	return m.infoVM
}

// selectVM moves the list selection to the VM called name.
func (m *dashModel) selectVM(name string) bool {
	for i, v := range m.vms {
		if v.Name == name {
			m.sel = i
			return true
		}
	}
	return false
}

// stepDetail moves to the previous or next section of the detail screen.
func (m *dashModel) stepDetail(d int) *app.DashAction {
	return m.gotoDetail((m.detailSec() + d + numDetails) % numDetails)
}

// gotoDetail shows section sec of the VM the detail screen is about.
func (m *dashModel) gotoDetail(sec int) *app.DashAction {
	if name := m.detailVM(); m.mode == modeLogs && !m.selectVM(name) {
		// The log of a VM the list no longer shows (filtered out, or gone).
		m.say(term.Clean(name)+" is not in the list shown", true)
		return nil
	}
	v, ok := m.selected()
	if !ok {
		m.mode = modeList
		m.say("No VM selected", true)
		return nil
	}
	m.status, m.statusE = "", false
	m.infoTop = 0
	if sec == detLogs {
		m.mode, m.logsVM, m.logs, m.logOff = modeLogs, v.Name, "", 0
		return &app.DashAction{Req: helperipc.Request{Op: helperipc.OpLogs, Name: v.Name, Lines: m.logLines()}}
	}
	m.infoSec = sec
	return m.openInfo()
}

// vmBack is where a question about the selected VM returns to: the detail
// screen when it was asked from there, else the list.
func (m *dashModel) vmBack() dashMode {
	if m.mode == modeInfo {
		return modeInfo
	}
	return modeList
}

func (m *dashModel) stepDetailVM(delta int) *app.DashAction {
	cur := m.detailVM()
	if !m.selectVM(cur) {
		m.mode = modeList
		m.say(term.Clean(cur)+" is no longer in the list", false)
		return nil
	}
	if len(m.vms) <= 1 {
		return nil
	}
	prev := m.mode
	m.mode = modeList
	if delta < 0 {
		m.key(dashKey{code: keyUp})
	} else {
		m.key(dashKey{code: keyDown})
	}
	m.infoTop = 0
	if prev == modeLogs {
		return m.gotoDetail(detLogs)
	}
	return m.openInfo()
}

func (m *dashModel) infoKey(k dashKey) *app.DashAction {
	r := rune(0)
	if k.code == keyRune {
		r = k.r
	}
	if m.infoSec == detLive {
		if act, done := m.liveKey(k); done {
			return act
		}
		if !m.selectVM(m.infoVM) {
			// The VM left the list. No other VM takes its place for a key.
			sel := m.sel
			m.sel = -1
			defer func() {
				if m.sel < 0 {
					m.sel = sel
				}
			}()
		}
	}
	page := max(m.h-8, 1)
	switch {
	case k.code == keyEsc || r == 'q' || r == 'i':
		m.mode = modeList
	case k.code == keyEnter:
		return nil
	case k.code == keyLeft || r == '[':
		return m.stepDetail(-1)
	case k.code == keyRight || r == ']':
		return m.stepDetail(1)
	case r == '<':
		return m.stepDetailVM(-1)
	case r == '>':
		return m.stepDetailVM(1)
	case r == 'A' && m.infoSec == detReach:
		m.pushBack()
		m.showNetOnly(m.infoVM, "", false)
		return m.gotoSection(screenNetwork, sectionIndex(screenNetwork, "net-activity"))
	case k.code == keyUp || r == 'k':
		m.infoTop = max(m.infoTop-1, 0)
	case k.code == keyDown || r == 'j':
		m.infoTop++
	case k.code == keyPgUp:
		m.infoTop = max(m.infoTop-page, 0)
	case k.code == keyPgDn:
		m.infoTop += page // clamped when drawn
	case k.code == keyHome:
		m.infoTop = 0
	case k.code == keyEnd:
		m.infoTop = 1 << 30
	default:
		// Other keys act on this VM as in the list (stop, pause, ...), and a
		// question they ask comes back here.
		m.mode = modeList
		act := m.key(k)
		switch m.mode {
		case modeList:
			m.mode = modeInfo
		case modeMessages:
			m.msgBack = modeInfo
		case modeHelp:
			m.helpBack = modeInfo // the keys of the details, and back to them
		case modeConfirm:
			if m.confirmBack == modeList {
				m.confirmBack = modeInfo
			}
		case modeText:
			if m.text.back == modeList {
				m.text.back = modeInfo
			}
		case modeMenu:
			if m.menu.back == modeList {
				m.menu.back = modeInfo
			}
		}
		return act
	}
	return nil
}

func (m *dashModel) logsKey(k dashKey) *app.DashAction {
	r := rune(0)
	if k.code == keyRune {
		r = k.r
	}
	switch {
	case k.code == keyEsc || r == 'q' || r == 'l':
		m.mode = modeList
	case k.code == keyEnter:
		return nil
	case k.code == keyLeft || r == '[':
		return m.stepDetail(-1)
	case k.code == keyRight || r == ']':
		return m.stepDetail(1)
	case r == '<':
		return m.stepDetailVM(-1)
	case r == '>':
		return m.stepDetailVM(1)
	case k.code == keyUp || r == 'k':
		m.logScroll(1)
	case k.code == keyDown || r == 'j':
		m.logScroll(-1)
	case k.code == keyPgUp:
		m.logScroll(max(m.h-6, 1))
	case k.code == keyPgDn:
		m.logScroll(-max(m.h-6, 1))
	case k.code == keyHome:
		m.logScroll(helperipc.MaxLogLines)
	case k.code == keyEnd:
		m.logOff = 0
	case r == '?' || r == 'h':
		m.openHelp(modeLogs)
	}
	return nil
}

// detailTabs is the header row of the detail screen: the VM, then its
// sections with the current one marked.
func (m *dashModel) detailTabs() []seg {
	name := []rune(term.Clean(m.detailVM()))
	if len(name) > 24 {
		name = append(name[:23], '…')
	}
	segs := []seg{{string(name), term.AnsiBold + term.AnsiBrightWhite}, {"  ", ""}}
	cur := m.detailSec()
	for i, n := range detailNames {
		if i == cur {
			segs = append(segs, seg{"[" + n + "]", term.AnsiBold + term.AnsiBrightCyan})
		} else {
			segs = append(segs, seg{" " + n + " ", term.AnsiDim + term.AnsiCyan})
		}
		segs = append(segs, seg{" ", ""})
	}
	return segs
}

// infoLines draws the section of the detail screen that shows.
func (m *dashModel) infoLines(w, room int) []string {
	if m.monitor || m.infoSec == detOverview {
		return m.overviewLines(w, room)
	}
	if m.infoSec == detLive {
		return m.liveScreen(w, room)
	}
	v, ok := m.selected()
	if !ok {
		return []string{m.fit([]seg{{" No VM selected", term.AnsiDim}}, w, false, "")}
	}
	d := m.info
	if m.infoVM != v.Name {
		d = nil
	}
	pg := &detailPage{m: m, w: w}
	if v.Recovery != "" {
		pg.text(v.Recovery, app.RecoveryStyle(v.Recovery))
	}
	switch {
	case d == nil && m.infoErr != "":
		pg.text("Cannot read the policy details: "+m.infoErr, term.AnsiYellow)
	case d == nil:
		pg.text(m.loading(), "")
	case m.infoSec == detReach:
		m.accessPage(pg, v, d)
	case m.infoSec == detSecurity:
		m.securityPage(pg, v, d)
	default:
		m.resourcesPage(pg, v, d)
	}
	return m.pageWindow(pg.lines, room, w, &m.infoTop)
}

// pageWindow shows room lines of a page from the scroll position top, and
// says which lines when the page is longer than the window.
func (m *dashModel) pageWindow(all []string, room, w int, top *int) []string {
	if len(all) <= room || room < 2 {
		*top = 0
		return all[:min(len(all), max(room, 0))]
	}
	*top = min(max(*top, 0), len(all)-(room-1))
	end := *top + room - 1
	out := append([]string{}, all[*top:end]...)
	return append(out, m.fit([]seg{{fmt.Sprintf(" Lines %d to %d of %d", *top+1, end, len(all)), term.AnsiDim}}, w, false, ""))
}

// detailPage collects the lines of one section: blocks one under the other,
// a blank line between them.
type detailPage struct {
	m     *dashModel
	w     int
	lines []string
}

func (p *detailPage) gap() {
	if len(p.lines) > 0 {
		p.lines = append(p.lines, "")
	}
}

func (p *detailPage) text(s, style string) {
	for _, l := range wrapText(s, p.w-2) {
		p.lines = append(p.lines, p.m.fit([]seg{{" " + l, style}}, p.w, false, ""))
	}
}

// table adds a block with the look of the list screens; the first heading
// names the block.
func (p *detailPage) table(cols []tcol, rows [][]tcell) {
	p.gap()
	p.lines = append(p.lines, p.m.table(cols, rows, -1, p.w, len(rows)+2)...)
}

// panels adds label and value blocks, side by side while the window has room.
func (p *detailPage) panels(ps ...panel) {
	var shown []panel
	for _, x := range ps {
		if len(x.rows) > 0 {
			shown = append(shown, x)
		}
	}
	if len(shown) == 0 {
		return
	}
	p.gap()
	n := min(infoColumns(p.w), 2, len(shown))
	for _, l := range p.m.columns(shown, n, p.w) {
		p.lines = append(p.lines, strings.TrimRight(l, " "))
	}
}

// splitDest splits "host:port" at the last colon.
func splitDest(s string) (host string, port int) {
	i := strings.LastIndex(s, ":")
	if i < 0 {
		return s, 0
	}
	port, _ = strconv.Atoi(s[i+1:])
	return s[:i], port
}

// egressRule is one row of VMDetail.Egress taken apart again.
type egressRule struct {
	dest, ports string
	readOnly    bool
}

func egressRules(rows []string) []egressRule {
	var out []egressRule
	for _, s := range rows {
		r := egressRule{}
		if t := strings.TrimSuffix(s, " (read-only)"); t != s {
			s, r.readOnly = t, true
		}
		if i := strings.LastIndex(s, ":"); i >= 0 {
			r.dest, r.ports = s[:i], s[i+1:]
		} else {
			r.dest = s
		}
		out = append(out, r)
	}
	return out
}

func (r egressRule) hasPort(port int) bool {
	for _, p := range strings.Split(r.ports, ",") {
		if p == strconv.Itoa(port) {
			return true
		}
	}
	return false
}

// routesOf are the routes of the Network screen that start or end at name.
func (m *dashModel) routesOf(name string) []app.RouteRow {
	var out []app.RouteRow
	for _, r := range m.allRoutes() {
		if r.From == name || r.To == name {
			out = append(out, r)
		}
	}
	return out
}

// accessPage: what the VM may reach, who may reach it, the limits on that,
// and what was refused, with the reason in plain words.
func (m *dashModel) accessPage(pg *detailPage, v helperipc.VMInfo, d *helperipc.VMDetail) {
	name := v.Name
	m.accessSummary(pg, v, d)
	rules := egressRules(d.Egress)
	if len(rules) > 0 { // none: the summary says so
		var rows [][]tcell
		for _, r := range rules {
			access, style := "Full", ""
			switch {
			case r.readOnly:
				access, style = "Read-only", term.AnsiCyan
			case r.dest == "host.scuro":
				access = "Service on this host"
			}
			rows = append(rows, []tcell{{r.dest, term.AnsiBold}, {r.ports, ""}, {access, style}})
		}
		pg.table([]tcol{{head: "INTERNET"}, {head: "PORTS"}, {head: "ACCESS", last: true}}, rows)
	}

	// Routes between VMs: both policies must agree, so the status is joined
	// from both ends, as on the Network screen.
	var rows [][]tcell
	if m.netLoaded {
		for _, r := range m.routesOf(name) {
			dir, peer := "To", r.To
			if r.To == name {
				dir, peer = "From", r.From
			}
			st := term.AnsiGreen
			switch r.Status {
			case app.StatusAgreed:
				st = term.AnsiCyan
			case app.StatusBlocked, app.StatusUnavailable:
				st = term.AnsiYellow
			}
			rows = append(rows, []tcell{{dir + " " + peer, term.AnsiBold}, {fmt.Sprint(r.Port), ""}, {r.Status, st}, {r.Note, term.AnsiDim}})
		}
	} else {
		// Until the other VMs' rules are read: this VM's own rules.
		for _, r := range d.Routes {
			to, port := splitDest(r)
			rows = append(rows, []tcell{{"To " + to, term.AnsiBold}, {fmt.Sprint(port), ""}, {"Checking", term.AnsiDim}, {"", ""}})
		}
		for _, l := range d.Listen {
			port, from, _ := strings.Cut(l, " <- ")
			rows = append(rows, []tcell{{"From " + from, term.AnsiBold}, {port, ""}, {"Checking", term.AnsiDim}, {"", ""}})
		}
	}
	if len(rows) > 0 {
		pg.table([]tcol{{head: "VM ROUTES"}, {head: "PORT"}, {head: "STATUS"}, {head: "DETAILS", drop: 1, last: true}}, rows)
	}

	if len(d.Secrets) > 0 {
		rows = nil
		for _, s := range d.Secrets {
			cred, rest, _ := strings.Cut(s, " -> ")
			hosts, header, _ := strings.Cut(rest, " via ")
			rows = append(rows, []tcell{{cred, term.AnsiBold}, {hosts, ""}, {header, ""}})
		}
		pg.table([]tcol{{head: "CREDENTIALS"}, {head: "SENT TO"}, {head: "HEADER", last: true}}, rows)
	}

	var host, lim panel
	host.title, lim.title = "THIS HOST", "LIMITS"
	if len(v.HostPorts) > 0 {
		hp := make([]string, len(v.HostPorts))
		for i, p := range v.HostPorts {
			hp[i] = fmt.Sprint(p)
		}
		host.kv("May Open", "Ports "+strings.Join(hp, ", "), "")
	}
	var open []string
	for _, f := range m.fwds {
		if f.Name == name {
			open = append(open, fmt.Sprintf("Port %s on %s (%s)", f.Port, app.Dash(f.Listen), app.Dash(app.ForwardState(f.State))))
		}
	}
	host.list("Forwards", open, 1<<30, term.AnsiGreen)
	lim.kv("Connects", d.ConnRate, "")
	if d.InspectRPM > 0 {
		lim.kv("Inspect", fmt.Sprintf("%d requests/min per host", d.InspectRPM), "")
	}
	if len(d.Budget) > 0 {
		style := ""
		switch d.BudgetState {
		case "spent":
			style = term.AnsiRed
		case "near", "unknown":
			style = term.AnsiYellow
		}
		lim.list("Budget", d.Budget, 1<<30, style)
		lim.kv("Resets", d.BudgetResets, "")
	}
	pg.panels(host, lim)

	// Blocked or failed: the same destination and reason once, newest first, each
	// with what it means for this VM.
	pg.gap()
	note := "Recent observations · cleared on router restart"
	if !d.Live {
		note = ""
	}
	pg.lines = append(pg.lines, m.titleLine("BLOCKED AND FAILED", note, pg.w))
	switch {
	case !d.Live:
		pg.text("Kept only while the VM runs.", term.AnsiDim)
	case len(d.Denied) == 0:
		pg.text("None", term.AnsiDim)
	}
	type group struct {
		x helperipc.DeniedInfo
		n int
	}
	var groups []group
	at := map[string]int{}
	dw := 0
	for _, x := range d.Denied {
		x.Dest, x.Reason = term.Clean(x.Dest), term.Clean(x.Reason)
		k := x.Dest + "\x00" + x.Reason
		if i, ok := at[k]; ok {
			groups[i].n++
			continue
		}
		at[k] = len(groups)
		groups = append(groups, group{x, 1})
		dw = max(dw, textCells(x.Dest))
	}
	dw = min(dw, 40)
	routes := m.routesOf(name)
	for _, g := range groups {
		dest := []rune(g.x.Dest)
		if len(dest) > dw {
			dest = append(dest[:dw-1], '…')
		}
		row := []seg{
			{" " + m.set.clock(time.Unix(g.x.At, 0)) + "  ", term.AnsiDim},
			{fmt.Sprintf("%-*s  ", dw, string(dest)), term.AnsiBold},
			{g.x.Reason, term.AnsiYellow},
		}
		if g.n > 1 {
			row = append(row, seg{fmt.Sprintf("  %d times", g.n), term.AnsiDim})
		}
		pg.lines = append(pg.lines, m.fit(ellipsis(row, pg.w), pg.w, false, ""))
		if why := explainDenial(g.x, d, name, routes, m.netLoaded); why != "" {
			for _, l := range wrapText(why, pg.w-12) {
				pg.lines = append(pg.lines, m.fit([]seg{{strings.Repeat(" ", 11) + l, term.AnsiDim}}, pg.w, false, ""))
			}
		}
	}
}

// reasonCause is the cause that each text of a recent refusal stands for.
// Several causes share a text: explainSite tells them apart by the policy.
// When a text changes, its earlier form stays here too, because the daemon can
// still run an older version than the dashboard.
var reasonCause = map[string]router.Cause{
	"Not allowed by the policy":                       router.NoRule,
	"Port is always blocked":                          router.PortBlocked,
	"Name resolves to a denied address":               router.ResolvesToBlockedAddress,
	"Inspection is off on this host":                  router.InspectionOff,
	"A network block is active for this VM":           router.NetworkingBlocked,
	"Workload networking is blocked by host controls": router.NetworkingBlocked, // v0.1.0-alpha.4
	"Connect rate exceeded":                           router.RateLimited,
	"Byte budget used up":                             router.BudgetUsed,
	"Byte budget unknown after daemon restart":        router.BudgetUnknown,
	"Too many open streams":                           router.TooManyStreams,
	"Malformed request":                               router.Malformed,
	"Policy no longer allows this destination":        router.PolicyChanged,
	"Request cap per host reached":                    router.RequestLimit,
}

// explainDenial says what a recent refusal means for this VM. It reads the
// VM's own policy and the routes joined from both ends, so "route not allowed"
// becomes the side that is missing. "" when there is nothing to add to the
// reason.
func explainDenial(x helperipc.DeniedInfo, d *helperipc.VMDetail, self string, routes []app.RouteRow, netLoaded bool) string {
	host, port := splitDest(x.Dest)
	switch x.Reason {
	case "Route not in the policy", "Route not allowed":
		if !netLoaded {
			return "A route needs a rule in this VM's policy and the agreement of the other VM."
		}
		for _, r := range routes {
			if r.From != self || r.To != host || r.Port != port {
				continue
			}
			switch {
			case r.Status == app.StatusOpen:
				return "Both policies agree now. It was blocked before that."
			case r.Status == app.StatusAgreed:
				return "Both policies agree, but " + host + " is not running."
			case r.Unavailable == "to":
				return "The policy has the route, but no VM called " + host + " is visible to this user."
			case strings.HasSuffix(r.Note, "does not serve this port"):
				return fmt.Sprintf("The policy has the route, but %s does not serve port %d.", host, port)
			case strings.Contains(r.Note, "does not allow"):
				return fmt.Sprintf("The policy has the route, but %s does not accept this VM on port %d.", host, port)
			case strings.HasPrefix(r.Note, "End-to-end"):
				return "The policy has the route, but end-to-end encryption is not set the same on both VMs."
			}
			return "The policy has the route, but it is blocked: " + r.Note + "."
		}
		return fmt.Sprintf("This VM's policy has no route to %s on port %d.", host, port)
	case "Route needs end-to-end on both VMs":
		return "End-to-end encryption must be set the same in both policies."
	}
	code := reasonCause[x.Reason]
	if strings.HasPrefix(x.Reason, "Credential swap:") {
		code = router.CredentialRefused
	}
	return explainSite(code, host, port, d)
}

// Words for the state of a security check. They say what the evidence
// supports, and the source column says where it comes from.
const (
	evVerified   = "Verified"           // observed by the host, or proven by a TPM quote
	evConfigured = "Configured"         // set by the host; the guest does not confirm it
	evPending    = "Pending"            // not complete yet
	evFailed     = "Failed"             // checked, and wrong
	evUnavail    = "Unavailable"        // wanted, but not there
	evDisabled   = "Disabled by policy" // the policy turns it off
	evBlocked    = "Blocked by control" // scuro control stops it for now
	evNA         = "Not applicable"
	evStopped    = "Not running"
)

func evStyle(s string) string {
	switch s {
	case evVerified:
		return term.AnsiGreen
	case evFailed:
		return term.AnsiRed
	case evPending, evUnavail, evDisabled, evBlocked:
		return term.AnsiYellow
	case evNA, evStopped:
		return term.AnsiDim
	}
	return ""
}

// secCheck is one row of the Security section.
type secCheck struct {
	name, state, now, policy, source string
}

// attestOf is the attestation of this session that still describes v.
func (m *dashModel) attestOf(v helperipc.VMInfo) (attestNote, bool) {
	a, ok := m.attests[v.Name]
	return a, ok && a.pid == v.PID
}

// securityChecks lists the checks of a VM with what the evidence supports.
func (m *dashModel) securityChecks(v helperipc.VMInfo, d *helperipc.VMDetail) []secCheck {
	if app.State(v) == helperipc.StateStopped {
		out := []secCheck{
			{"Channel", evStopped, "-", d.SecureChannel, ""},
			{"TPM", evStopped, "-", d.BootTPM, ""},
			{"E2E", evStopped, "-", d.EndToEnd, ""},
		}
		if d.ScratchMiB > 0 {
			out = append(out, secCheck{"Scratch", evStopped, "-", d.ScratchEnc, ""})
		}
		return out
	}
	// off says a missing protection is the policy's choice, an image without
	// the agent's, or neither.
	off := func(setting string) (string, string) {
		switch {
		case setting == "off":
			return evDisabled, "Policy"
		case v.NoAgent:
			return evNA, "Image has no agent"
		}
		return evUnavail, "Host observation"
	}
	var out []secCheck

	c := secCheck{name: "Channel", now: app.Dash(v.Channel), policy: d.SecureChannel}
	switch v.Channel {
	case "secure":
		c.state, c.source = evVerified, "Host observation"
	case "waiting":
		c.state, c.source = evPending, "Agent has not enrolled yet"
	default:
		c.state, c.source = off(d.SecureChannel)
	}
	out = append(out, c)

	c = secCheck{name: "TPM", now: app.Dash(v.TPM), policy: d.BootTPM}
	a, attested := m.attestOf(v)
	switch {
	case v.TPM == helperipc.TPMMeasured && attested && a.ok:
		c.state, c.source = evVerified, "TPM quote "+m.set.clock(a.at)
	case v.TPM == helperipc.TPMMeasured && attested:
		c.state, c.source = evFailed, "TPM quote "+m.set.clock(a.at)
	case v.TPM == helperipc.TPMMeasured:
		c.state, c.source = evPending, "Key enrolled. No quote requested yet"
	case v.TPM == helperipc.TPMWaiting || v.TPM == helperipc.TPMAttached:
		c.state, c.source = evPending, "Agent has not enrolled yet"
	default:
		c.state, c.source = off(d.BootTPM)
	}
	out = append(out, c)

	c = secCheck{name: "E2E", now: app.E2E(v), policy: d.EndToEnd}
	if v.EndToEnd == helperipc.EndToEndOn {
		c.state, c.source = evConfigured, "Host setting"
	} else {
		c.state, c.source = off(d.EndToEnd)
	}
	out = append(out, c)

	c = secCheck{name: "Scratch", now: app.Dash(v.Scratch), policy: d.ScratchEnc}
	switch v.Scratch {
	case helperipc.ScratchEncrypted:
		c.state, c.source = evConfigured, "Host setting"
	case "":
		c.state, c.source, c.policy = evNA, "No scratch disk", "-"
	default:
		c.state, c.source = off(d.ScratchEnc)
	}
	out = append(out, c)

	c = secCheck{name: "Inspect", now: app.Dash(v.Inspect), policy: "-"}
	switch v.Inspect {
	case "":
		c.state, c.source = evNA, "No rule needs it"
	case helperipc.InspectOff:
		c.state, c.source = evUnavail, "Off on this host"
	default:
		c.state, c.source = evConfigured, "Router setting"
	}
	out = append(out, c)

	c = secCheck{name: "Isolation", now: "-", policy: "-"}
	switch {
	case v.Stats != nil && v.Stats.NetCheck == proto.NetIsolated:
		c.state, c.now, c.source = evVerified, "isolated", "Guest report"
	case v.Stats != nil && v.Stats.NetCheck == proto.NetLeak:
		c.state, c.now, c.source = evFailed, "leak", "Guest report"
	case v.NoAgent:
		c.state, c.source = evNA, "Image has no agent"
	case v.Health == helperipc.HealthStarting:
		c.state, c.source = evPending, "Guest has not reported yet"
	default:
		c.state, c.source = evUnavail, "No guest report"
	}
	out = append(out, c)
	if len(v.NetworkBlocks) > 0 {
		out = append(out, secCheck{name: "Network", state: evBlocked, now: "Blocked", policy: "-", source: app.NetworkBlockText(v.NetworkBlocks)})
	}
	if slices.Contains(v.ChecksOff, helperipc.CheckDiskHash) {
		out = append(out, secCheck{name: "Disk Hash", state: evDisabled, now: "Off", policy: "Off", source: "Policy"})
	}
	if slices.Contains(v.ChecksOff, helperipc.CheckRollback) {
		out = append(out, secCheck{name: "Rollback", state: evDisabled, now: "Off", policy: "Off", source: "Policy"})
	}
	return out
}

// securityPage: each check with what the evidence supports and its source,
// the policy's own settings with the whole policy hash, and the last
// attestation, kept apart from the hash the router reports.
func (m *dashModel) securityPage(pg *detailPage, v helperipc.VMInfo, d *helperipc.VMDetail) {
	var rows [][]tcell
	for _, c := range m.securityChecks(v, d) {
		rows = append(rows, []tcell{{c.name, term.AnsiBold}, {c.state, evStyle(c.state)}, {app.Shown(c.now), ""}, {app.Shown(c.policy), settingStyle(c.policy)}, {c.source, term.AnsiDim}})
	}
	pg.table([]tcol{{head: "CHECK"}, {head: "STATE"}, {head: "NOW", drop: 2}, {head: "POLICY", drop: 1}, {head: "SOURCE", last: true}}, rows)

	var pol panel
	pol.title = "POLICY"
	pol.kv("Tier", app.Dash(d.Tier)+" or stronger", "")
	pol.kv("Rollback", app.Shown(d.Rollback), settingStyle(d.Rollback))
	if d.VaultMiB > 0 {
		pol.kv("Vault", app.Shown(d.VaultSeal), settingStyle(d.VaultSeal))
	}
	if d.GPUMode == "vfio" {
		pol.kv("VRAM Wipe", app.Shown(d.VRAMWipe), settingStyle(d.VRAMWipe))
	}
	from := "Saved. Used at the next start"
	if d.Live {
		from = "Active (router report)"
	}
	pol.kv("Hash", app.Dash(d.PolicyHash), "")
	if d.Live && d.SavedPolicyHash != "" {
		pol.kv("Saved hash", d.SavedPolicyHash, "")
	}
	for _, line := range d.SavedChanges {
		pol.kv("Next boot", term.Clean(line), term.AnsiYellow)
	}
	pol.kv("", from, term.AnsiDim)
	pg.gap()
	pg.lines = append(pg.lines, m.panelLines(pol, pg.w)...)

	var at panel
	at.title = "ATTESTATION"
	a, ok := m.attestOf(v)
	switch {
	case app.State(v) == helperipc.StateStopped:
		at.plainRow("Needs a running VM", term.AnsiDim)
	case v.TPM != helperipc.TPMMeasured:
		at.plainRow("No measured boot to attest", term.AnsiDim)
	case !ok:
		at.plainRow("Not attested in this session", term.AnsiDim)
	default:
		style := term.AnsiGreen
		if !a.ok {
			style = term.AnsiRed
		}
		at.kv("Checked", m.set.clock(a.at), "")
		for _, l := range wrapText(term.Clean(a.text), pg.w-13) {
			at.kv("", l, style)
		}
	}
	pg.gap()
	pg.lines = append(pg.lines, m.panelLines(at, pg.w)...)
}

// resourcesPage: what the policy gives the VM, what the guest says it uses,
// and what its process takes on the host, each under its source.
func (m *dashModel) resourcesPage(pg *detailPage, v helperipc.VMInfo, d *helperipc.VMDetail) {
	stopped := app.State(v) == helperipc.StateStopped
	var al, use, host, vol panel
	al.title, use.title, host.title, vol.title = "ALLOCATED BY THE POLICY", "IN USE (GUEST REPORT)", "ON THIS HOST", "VOLUMES"

	al.kv("vCPUs", fmt.Sprint(d.VCPUs), "")
	al.kv("Memory", term.FormatMiB(int64(d.MemoryMiB)), "")
	if d.ScratchMiB > 0 {
		al.kv("Scratch", term.FormatMiB(int64(d.ScratchMiB)), "")
	}
	if d.VaultMiB > 0 {
		al.kv("Vault", term.FormatMiB(int64(d.VaultMiB)), "")
	}
	if d.MaxPIDs > 0 {
		al.kv("Max PIDs", fmt.Sprint(d.MaxPIDs), "")
	}
	if len(d.GPUDevices) == 0 {
		al.kv("GPU", "None", "")
	} else {
		al.list("GPU", d.GPUDevices, 1<<30, term.AnsiMagenta)
	}

	of := func(used, total int64) (string, string) {
		pct := int(used * 100 / total)
		return fmt.Sprintf("%s %3d%%  %s of %s", app.UsageBar(pct), pct, term.FormatMiB(used), term.FormatMiB(total)), app.UsageStyle(pct)
	}
	switch s := v.Stats; {
	case stopped:
		use.plainRow("Not running", term.AnsiDim)
	case s == nil && v.NoAgent:
		use.plainRow("The image has no agent to report", term.AnsiDim)
	case s == nil:
		use.plainRow("No report (health "+app.Health(v)+")", term.AnsiDim)
	default:
		cb, cs := app.CPUBar(v)
		use.kv("CPU", cb, cs)
		if s.MemTotalMiB > 0 {
			t, st := of(s.MemUsedMiB, s.MemTotalMiB)
			use.kv("Memory", t, st)
		}
		if s.ScratchTotal > 0 {
			t, st := of(s.ScratchUsed, s.ScratchTotal)
			use.kv("Scratch", t, st)
		}
		if s.VaultTotal > 0 {
			t, st := of(s.VaultUsed, s.VaultTotal)
			use.kv("Vault", t, st)
		}
	}

	if v.Label != "" && v.Label != v.Name {
		host.kv("Label", term.Clean(v.Label), "")
	}
	host.kv("Name", v.Name, "")
	host.kv("Hostname", v.Name+".scuro", "")
	host.kv("Image", app.Dash(v.Image), term.AnsiCyan)
	if v.Programs != "" {
		host.kv("Programs", app.ProgramsText(v.Programs), "")
	}
	host.kv("Owner", app.Dash(v.Owner), "")
	if !stopped {
		if v.Started != 0 {
			host.kv("Uptime", app.FormatUptime(m.now.Unix()-v.Started), "")
		}
		if p, ok := m.vmHostUse(v); ok {
			host.kv("Memory", term.FormatMiB(int64(p.RSSKiB>>10))+" resident", "")
			host.kv("CPU", procCPU(p), "")
		}
		if len(v.GPUs) > 0 {
			host.list("GPU", v.GPUs, 1<<30, term.AnsiMagenta)
		}
		host.kv("Process", fmt.Sprintf("pid %d", v.PID), "")
		host.kv("VSOCK CID", fmt.Sprintf("cid %d", v.CID), "")
	}

	for _, x := range d.Volumes {
		name, mount, _ := strings.Cut(x, " -> ")
		vol.kv("", name+" at "+mount, "")
	}
	pg.panels(al, use, host, vol)
}
