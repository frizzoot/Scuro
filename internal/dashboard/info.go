package dashboard

import (
	"fmt"
	"strings"
	"time"

	"scuro/internal/app"
	"scuro/internal/helperipc"
	"scuro/internal/policy"
	"scuro/internal/term"
)

// The Overview of the detail screen (Enter or i): the selected VM on one
// screen, in four panels. Live facts come from the VM list the dashboard
// already has; what the policy says (resources, network rules, opt-outs)
// comes from one daemon request (OpInfo), refreshed with the list. The other
// sections of the detail screen are in dashboard_details.go.

// panel is a titled block of rows.
type panel struct {
	title string
	rows  [][]seg
	// noteAt is the width values with a note after them are padded to, so
	// the notes line up whatever the values are.
	noteAt int
}

func (p *panel) kv(label, value, style string, extra ...seg) {
	if len(extra) > 0 {
		value = fmt.Sprintf("%-*s", max(p.noteAt, 10), term.Clean(value)) // line the policy notes up
	}
	row := []seg{{fmt.Sprintf(" %-9s ", label), term.AnsiDim}, {term.Clean(value), style}}
	p.rows = append(p.rows, append(row, extra...))
}

// list shows items under one label; the label is blank after the first line.
// More than max items are folded into "+N more".
func (p *panel) list(label string, items []string, max int, style string) {
	for i, it := range items {
		if i == max {
			p.rows = append(p.rows, []seg{{fmt.Sprintf(" %-9s +%d more", "", len(items)-max), term.AnsiDim}})
			return
		}
		l := ""
		if i == 0 {
			l = label
		}
		p.kv(l, it, style)
	}
}

func (p *panel) plainRow(s, style string) { p.rows = append(p.rows, []seg{{" " + s, style}}) }

// summaryTile is one compact two-line metric block (bold value over dim label).
type summaryTile struct {
	value, valueStyle string
	label, labelStyle string
}

// summaryStrip renders up to four aligned two-line summary tiles across w
// columns on surfChrome when themed (or plain when unthemed).
func (m *dashModel) summaryStrip(tiles []summaryTile, w int) []string {
	if len(tiles) == 0 || w < 72 {
		return nil
	}
	gap := 2
	colW := (w - 2 - gap*(len(tiles)-1)) / len(tiles)
	if colW < 14 {
		return nil
	}
	return m.tileRows(tiles, w, colW)
}

// tileRows draws the tiles in columns of colW cells.
func (m *dashModel) tileRows(tiles []summaryTile, w, colW int) []string {
	padCell := func(s string, width int) string {
		r := clipRunes([]rune(term.Clean(s)), width, false)
		return string(r) + strings.Repeat(" ", max(width-runesCells(r), 0))
	}
	topSegs := []seg{{" ", ""}}
	botSegs := []seg{{" ", ""}}
	for i, t := range tiles {
		if i > 0 {
			topSegs = append(topSegs, seg{"  ", ""})
			botSegs = append(botSegs, seg{"  ", ""})
		}
		vs := t.valueStyle
		if vs == "" {
			vs = term.AnsiBold + term.AnsiBrightWhite
		} else if !strings.Contains(vs, term.AnsiBold) {
			vs = term.AnsiBold + vs
		}
		ls := t.labelStyle
		if ls == "" {
			ls = term.AnsiDim
		}
		topSegs = append(topSegs, seg{padCell(t.value, colW), vs})
		botSegs = append(botSegs, seg{padCell(t.label, colW), ls})
	}
	if m.themeOn() {
		return []string{
			m.fitSurface(topSegs, w, true, surfChrome),
			m.fitSurface(botSegs, w, true, surfChrome),
		}
	}
	return []string{
		m.fit(topSegs, w, false, ""),
		m.fit(botSegs, w, false, ""),
	}
}

// lines draws the panel in exactly w columns.
func (m *dashModel) panelLines(p panel, w int) []string {
	rule := max(0, w-textCells(p.title)-3)
	if m.monitor {
		// A light bar across the panel's width: the panels stand apart.
		out := []string{m.fit([]seg{{" " + p.title, stRev}}, w, true, stRev)}
		for _, r := range p.rows {
			out = append(out, m.fit(ellipsis(r, w), w, true, ""))
		}
		return out
	}
	if m.themeOn() && w >= 28 {
		if m.fine && w >= 36 {
			// Framed card on surfChrome with rounded border and 1-cell inner padding.
			innerW := w - 2
			headRule := max(0, innerW-textCells(p.title)-3)
			out := []string{m.fitSurface([]seg{
				{"╭─ ", term.AnsiDim},
				{p.title, term.AnsiBold + term.AnsiBrightBlue},
				{" " + strings.Repeat("─", headRule) + "╮", term.AnsiDim},
			}, w, true, surfChrome)}
			for _, r := range p.rows {
				clipped := ellipsis(r, innerW)
				used := segWidth(clipped)
				rowSegs := append([]seg{{"│", term.AnsiDim}}, clipped...)
				if pad := innerW - used; pad > 0 {
					rowSegs = append(rowSegs, seg{strings.Repeat(" ", pad), ""})
				}
				rowSegs = append(rowSegs, seg{"│", term.AnsiDim})
				out = append(out, m.fitSurface(rowSegs, w, true, surfChrome))
			}
			out = append(out, m.fitSurface([]seg{{"╰" + strings.Repeat("─", innerW) + "╯", term.AnsiDim}}, w, true, surfChrome))
			return out
		}
		// Narrow themed fallback: subtle surface without spending 2 cols on borders.
		out := []string{m.fitSurface([]seg{{" " + p.title + " ", term.AnsiBold + term.AnsiBrightBlue}, {strings.Repeat("─", rule), term.AnsiDim}}, w, true, surfChrome)}
		for _, r := range p.rows {
			out = append(out, m.fitSurface(ellipsis(r, w), w, true, surfChrome))
		}
		return out
	}
	out := []string{m.fit([]seg{{" " + p.title + " ", term.AnsiBold + term.AnsiBrightBlue}, {strings.Repeat("─", rule), term.AnsiDim}}, w, true, "")}
	for _, r := range p.rows {
		out = append(out, m.fit(ellipsis(r, w), w, true, ""))
	}
	return out
}

// ellipsis cuts a row that is wider than w and marks the cut with "…".
func ellipsis(row []seg, w int) []seg {
	n := 0
	for _, sg := range row {
		n += textCells(sg.s)
	}
	if n <= w || w < 2 {
		return row
	}
	keep, out := w-1, []seg{}
	for _, sg := range row {
		r := []rune(sg.s)
		if len(r) >= keep {
			out = append(out, seg{string(r[:keep]), sg.style})
			keep = 0
			break
		}
		out = append(out, sg)
		keep -= len(r)
	}
	return append(out, seg{"…", term.AnsiDim})
}

// columns packs panels into n columns of width w, each panel going under the
// shortest column so far, and returns the screen lines.
func (m *dashModel) columns(ps []panel, n, w int) []string {
	gap := "  "
	if m.monitor {
		gap = " │ " // a rule between the columns
	}
	cw := (w - textCells(gap)*(n-1)) / n
	cols := make([][]string, n)
	for _, p := range ps {
		at := 0
		for i := range cols {
			if len(cols[i]) < len(cols[at]) {
				at = i
			}
		}
		if len(cols[at]) > 0 {
			cols[at] = append(cols[at], strings.Repeat(" ", cw))
		}
		cols[at] = append(cols[at], m.panelLines(p, cw)...)
	}
	height := 0
	for _, c := range cols {
		height = max(height, len(c))
	}
	out := make([]string, height)
	for i := range out {
		var b strings.Builder
		for j, c := range cols {
			if j > 0 {
				if m.monitor {
					b.WriteString(m.fit([]seg{{gap, term.AnsiDim}}, 3, true, ""))
				} else {
					b.WriteString(gap)
				}
			}
			if i < len(c) {
				b.WriteString(c[i])
			} else {
				b.WriteString(strings.Repeat(" ", cw))
			}
		}
		out[i] = b.String()
	}
	return out
}

// infoColumns is how many panel columns a window of width w gets: about 50
// columns each, one to four.
func infoColumns(w int) int { return min(max(w/50, 1), 4) }

// monitorColumns: the four panels sit in one, two (a square) or four columns,
// never three, which would leave one panel alone.
func monitorColumns(w int) int {
	switch {
	case w >= 200:
		return 4
	case w >= 100:
		return 2
	}
	return 1
}

// settingStyle colours a policy setting: "off" is an insecure opt-out.
func settingStyle(s string) string {
	if s == "off" {
		return term.AnsiYellow
	}
	return ""
}

func policyNote(setting string) seg {
	return seg{"   Policy: " + app.Shown(setting), settingStyle(setting) + term.AnsiDim}
}

func (m *dashModel) overviewLines(w, room int) []string {
	v, ok := m.selected()
	if !ok {
		return []string{m.fit([]seg{{" No VM selected", term.AnsiDim}}, w, false, "")}
	}
	d := m.info
	if m.infoVM != v.Name {
		d = nil
	}
	stopped := app.State(v) == helperipc.StateStopped
	// Lists get longer on taller windows.
	lim := min(max(4+(m.h-24)/3, 3), 12)

	// Header: name and the one-line verdict.
	verdict, vstyle := "Security checks all as intended", term.AnsiGreen
	switch {
	case stopped:
		verdict, vstyle = "Live checks need a running VM", term.AnsiDim
	case len(app.SecurityIssues(v)) > 0:
		verdict, vstyle = "Look at: "+strings.Join(app.SecurityIssues(v), ", "), term.AnsiYellow
	}
	head := m.fit([]seg{{" " + term.Clean(v.Name), term.AnsiBold}, {"   " + verdict, vstyle}}, w, false, "")
	if m.monitor {
		head = m.fit([]seg{{" " + term.Clean(v.Name) + " ", stRev}, {"  " + verdict, vstyle}}, w, false, "")
	}

	// Status: what is happening now.
	var st panel
	st.title = "STATUS"
	st.kv("State", app.Shown(app.State(v)), app.StateStyle(v))
	if m.infoVM == v.Name {
		st.list("Projects", m.vmProjects, lim, term.AnsiCyan)
	}
	if stopped {
		st.kv("Image", app.Dash(v.Image), term.AnsiCyan)
		if v.Programs != "" {
			st.kv("Programs", app.ProgramsText(v.Programs), "")
		}
		st.kv("Owner", app.Dash(v.Owner), "")
	} else {
		st.kv("Health", app.Shown(app.Health(v)), app.HealthStyle(v))
		if v.ExecState != "" {
			st.kv("Commands", app.Shown(v.ExecState), "")
		}
		if v.Started != 0 {
			st.kv("Uptime", app.FormatUptime(m.now.Unix()-v.Started), "")
		}
		cb, cs := app.CPUBar(v)
		st.kv("CPU", cb, cs)
		mb, ms := app.MemBar(v)
		st.kv("Memory", mb, ms)
		st.kv("Disk", app.DiskUse(v), app.DiskStyle(v))
		st.kv("Image", app.Dash(v.Image), term.AnsiCyan)
		if v.Programs != "" {
			st.kv("Programs", app.ProgramsText(v.Programs), "")
		}
		st.kv("Owner", app.Dash(v.Owner), "")
		st.kv("IDs", fmt.Sprintf("cid %d   pid %d", v.CID, v.PID), "")
	}

	// Security: the live result next to what the policy asked for.
	var se panel
	se.title = "SECURITY"
	sty := func(good bool) string {
		if good {
			return term.AnsiGreen
		}
		return term.AnsiYellow
	}
	pol := func(f func(*helperipc.VMDetail) string) seg {
		if d == nil {
			return seg{}
		}
		return policyNote(f(d))
	}
	if stopped {
		se.plainRow("Not running. The policy asks for:", term.AnsiDim)
		if d != nil {
			se.kv("Channel", app.Shown(d.SecureChannel), settingStyle(d.SecureChannel))
			se.kv("TPM", app.Shown(d.BootTPM), settingStyle(d.BootTPM))
			se.kv("Scratch", app.Shown(d.ScratchEnc), settingStyle(d.ScratchEnc))
			se.kv("E2E", app.Shown(d.EndToEnd), settingStyle(d.EndToEnd))
		}
	} else {
		// The widest live value sets where the policy notes start.
		for _, x := range []string{app.Shown(app.Dash(v.Channel)), app.Shown(app.Dash(v.TPM)), app.Shown(app.Dash(v.Scratch)), app.Shown(app.E2E(v))} {
			se.noteAt = max(se.noteAt, textCells(term.Clean(x)))
		}
		se.noteAt += 2
		se.kv("Channel", app.Shown(app.Dash(v.Channel)), sty(v.Channel == "secure"), pol(func(d *helperipc.VMDetail) string { return d.SecureChannel }))
		se.kv("TPM", app.Shown(app.Dash(v.TPM)), sty(v.TPM == helperipc.TPMMeasured), pol(func(d *helperipc.VMDetail) string { return d.BootTPM }))
		se.kv("Scratch", app.Shown(app.Dash(v.Scratch)), sty(v.Scratch != helperipc.ScratchPlain), pol(func(d *helperipc.VMDetail) string { return d.ScratchEnc }))
		se.kv("E2E", app.Shown(app.E2E(v)), sty(v.EndToEnd == helperipc.EndToEndOn), pol(func(d *helperipc.VMDetail) string { return d.EndToEnd }))
		in := "None needed"
		if v.Inspect != "" {
			in = v.Inspect
		}
		if len(v.NetworkBlocks) > 0 {
			se.kv("Network", "Blocked", term.AnsiYellow, seg{app.NetworkBlockText(v.NetworkBlocks), term.AnsiDim})
		}
		se.kv("Inspect", in, sty(v.Inspect != helperipc.InspectOff))
	}
	if d != nil {
		se.kv("Tier", app.Dash(d.Tier), "")
		se.kv("Rollback", app.Shown(d.Rollback), settingStyle(d.Rollback))
		se.kv("Policy", shortHash(d.PolicyHash), term.AnsiDim)
		if d.Live && d.SavedPolicyHash != "" {
			se.kv("Saved", shortHash(d.SavedPolicyHash), term.AnsiDim)
		}
		if d.VaultMiB > 0 {
			se.kv("Vault", app.Shown(d.VaultSeal), settingStyle(d.VaultSeal))
		}
		if d.GPUMode == "vfio" {
			se.kv("VRAM Wipe", app.Shown(d.VRAMWipe), settingStyle(d.VRAMWipe))
		}
	}

	// Resources: what the VM was given.
	var re panel
	re.title = "RESOURCES"
	if d == nil {
		re.plainRow(m.infoWait(), term.AnsiDim)
	} else {
		re.kv("vCPUs", fmt.Sprint(d.VCPUs), "")
		re.kv("Memory", term.FormatMiB(int64(d.MemoryMiB)), "")
		if d.ScratchMiB > 0 {
			re.kv("Scratch", term.FormatMiB(int64(d.ScratchMiB)), "")
		}
		if d.VaultMiB > 0 {
			re.kv("Vault", term.FormatMiB(int64(d.VaultMiB)), "")
		}
		if d.MaxPIDs > 0 {
			re.kv("Max PIDs", fmt.Sprint(d.MaxPIDs), "")
		}
		gpu := "None"
		if len(d.GPUDevices) > 0 {
			gpu = strings.Join(d.GPUDevices, ", ")
		}
		re.kv("GPU", gpu, term.AnsiMagenta)
		re.list("Volumes", d.Volumes, lim-1, "")
	}
	if p, ok := m.vmHostUse(v); ok && !stopped {
		// What the VM's process takes on the host, beside what it was given.
		re.kv("Host Use", term.FormatMiB(int64(p.RSSKiB>>10))+" resident, "+procCPU(p), "")
	}

	// Network: what it may reach and who may reach it.
	var ne panel
	ne.title = "NETWORK"
	if d == nil {
		ne.plainRow(m.infoWait(), term.AnsiDim)
	} else {
		if len(d.Egress) == 0 {
			ne.kv("Egress", "None (all outbound denied)", term.AnsiDim)
		} else {
			label := "Egress"
			if d.FullInternet {
				ne.kv(label, policy.FullInternetNote, term.AnsiYellow)
				label = ""
			}
			ne.list(label, d.Egress, lim, "")
		}
		if len(d.Routes) > 0 {
			ne.list("To VMs", d.Routes, lim-1, "")
		}
		if len(d.Listen) > 0 {
			ne.list("Serves", d.Listen, lim-1, "")
		}
		if len(d.Secrets) > 0 {
			ne.list("Secrets", d.Secrets, lim-1, term.AnsiYellow)
		}
		if len(v.HostPorts) > 0 {
			hp := make([]string, len(v.HostPorts))
			for i, p := range v.HostPorts {
				hp[i] = fmt.Sprint(p)
			}
			ne.kv("Host", "forward "+strings.Join(hp, ","), "")
		}
		ne.kv("Rate", d.ConnRate+" connects", term.AnsiDim)
		if d.InspectRPM > 0 {
			ne.kv("Inspect", fmt.Sprintf("%d requests/min per host", d.InspectRPM), term.AnsiDim)
		}
		if len(d.Budget) > 0 {
			style := term.AnsiDim
			switch d.BudgetState {
			case "spent":
				style = term.AnsiRed
			case "near", "unknown":
				style = term.AnsiYellow
			}
			ne.list("Budget", d.Budget, lim-1, style)
			ne.kv("Resets", d.BudgetResets, term.AnsiDim)
		}
		if x := d.LastStream; x != nil {
			ne.kv("Last open", term.Clean(x.Kind+" "+x.Dest), "")
		}
		if len(d.Denied) > 0 {
			rows := make([]string, len(d.Denied))
			for i, x := range d.Denied {
				rows[i] = deniedRow(x)
			}
			ne.list("Denied", rows, lim-1, term.AnsiYellow)
		}
	}
	if n := m.forwardCount(v.Name); n > 0 {
		ne.kv("Forwards", fmt.Sprintf("%d background", n), term.AnsiGreen)
	}

	n := infoColumns(w)
	if m.monitor {
		n = monitorColumns(w)
	}
	out := m.columns([]panel{st, se, re, ne}, n, w)
	out = append([]string{head, ""}, out...)
	if m.infoErr != "" {
		out = append(out, "", m.fit([]seg{{" Policy details unavailable: " + m.infoErr, term.AnsiYellow}}, w, false, ""))
	}
	if !m.monitor {
		return m.pageWindow(out, room, w, &m.infoTop)
	}
	if len(out) > room {
		out = append(out[:max(room-1, 0)], m.fit([]seg{{" (Terminal too short: enlarge it to see everything)", term.AnsiDim}}, w, false, ""))
	}
	return out
}

// deniedRow is one recent refusal: time, destination and why.
func deniedRow(x helperipc.DeniedInfo) string {
	return fmt.Sprintf("%s  %s  %s", time.Unix(x.At, 0).Format("15:04:05"), term.Clean(x.Dest), term.Clean(strings.TrimSpace(x.Kind+" "+x.Code+" "+x.Reason)))
}

func (m *dashModel) infoWait() string {
	if m.infoErr != "" {
		return "Unavailable"
	}
	return m.loading()
}

func (m *dashModel) forwardCount(name string) int {
	n := 0
	for _, f := range m.fwds {
		if f.Name == name {
			n++
		}
	}
	return n
}

// shortHash shortens "sha256:<64 hex>" to the prefix and the first 12 digits,
// enough to tell two policies apart; `scuro attest NAME` prints the whole hash.
func shortHash(h string) string {
	if len(h) > 7+12 {
		return h[:7+12]
	}
	return app.Dash(h)
}
