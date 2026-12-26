package dashboard

import (
	"fmt"
	"slices"
	"strings"

	"scuro/internal/app"
	"scuro/internal/helperipc"
	"scuro/internal/term"
)

// Breakdowns: i on an Inventory row splits its count into the groups its
// detail names (running, paused, stopped; usable, not usable; ...), lists the
// resources of a group, and opens the section that lists them with the one
// chosen selected. The groups are counted from the same report and with the
// same rules as the row, so the two always agree. A group of one resource
// opens it at once. The picker only reads.

type drillItem struct {
	label, note string
	to          app.AttnItem // the resource and the section that lists it
	project     string       // or a project's path: its page opens
}

type drillGroup struct {
	label string
	items []drillItem
}

// drillNoun is what one resource of a row is called, and many.
var drillNoun = map[string][2]string{
	"Projects": {"project", "projects"}, "Machines": {"VM", "VMs"}, "Routes": {"route", "routes"},
	"Host Access": {"rule", "rules"}, "Forwards": {"forward", "forwards"}, "Images": {"image", "images"},
	"Guest Kernels": {"kernel", "kernels"}, "Policies": {"policy", "policies"}, "Secrets": {"secret", "secrets"},
	"Vaults": {"vault", "vaults"}, "Disks": {"disk", "disks"}, "GPUs": {"card", "cards"},
}

// homeHostRows are the host access rows Home counts: all, or those of the
// selected project's members.
func (m *dashModel) homeHostRows() []app.HostRow {
	if m.rep == nil {
		return nil
	}
	if m.scope.path == "" {
		return app.BuildHostRows(m.rep.Net, m.rep.Firewall)
	}
	p, _ := m.scopeProject()
	return scopedHostRows(m.rep, p)
}

// breakdown splits row resource of the report in view into its groups, in
// the order the row's detail names them. Empty groups are left out.
func (m *dashModel) breakdown(resource string) []drillGroup {
	d := m.homeData()
	if d == nil {
		return nil
	}
	var groups []drillGroup
	add := func(group string, it drillItem) {
		for i := range groups {
			if groups[i].label == group {
				groups[i].items = append(groups[i].items, it)
				return
			}
		}
		groups = append(groups, drillGroup{group, []drillItem{it}})
	}
	at := func(kind, key string, g int, sec string) app.AttnItem {
		return app.AttnItem{Kind: kind, Name: term.Clean(key), Key: key, Screen: g, Section: sec}
	}
	order := func(labels ...string) {
		var out []drillGroup
		for _, l := range labels {
			for _, g := range groups {
				if g.label == l {
					out = append(out, g)
				}
			}
		}
		groups = out
	}
	switch resource {
	case "Projects":
		ps := m.homeIndex
		if p, ok := m.scopeProject(); ok {
			ps = []app.ProjectResult{p}
		}
		for _, p := range ps {
			add("Projects", drillItem{label: term.Clean(p.Name), note: m.projectsRow([]app.ProjectResult{p}).Detail, project: p.Path})
		}
	case "Machines":
		var own, owned int
		for _, v := range d.VMs {
			if v.OwnerUID != nil {
				owned++
				if *v.OwnerUID == d.UID {
					own++
				}
			}
		}
		for _, v := range d.VMs {
			group := "Running"
			switch app.State(v) {
			case helperipc.StateStopped:
				group = "Stopped"
			case helperipc.StatePaused:
				group = "Paused"
			}
			note := app.Shown(app.State(v))
			if v.Image != "" {
				note += ", image " + term.Clean(v.Image)
			}
			if v.Health != "" && v.Health != helperipc.HealthOK && group == "Running" {
				note += ", health " + app.Shown(v.Health)
			}
			it := drillItem{label: app.LabelAndHost(v.Label, v.Name), note: note, to: at("Machine", v.Name, screenMachines, "All")}
			add(group, it)
			if owned > 0 && own != len(d.VMs) && v.OwnerUID != nil && *v.OwnerUID == d.UID {
				add("Own", it)
			}
		}
		order("Running", "Paused", "Stopped", "Own")
	case "Routes":
		for _, r := range m.homeRoutes() {
			note := r.Note
			if note == "" {
				note = r.Status
			}
			add(r.Status, drillItem{label: fmt.Sprintf("%s to %s on port %d", term.Clean(r.From), term.Clean(r.To), r.Port), note: term.Clean(note),
				to: at("Route", routeKey(r), screenNetwork, "Routes")})
		}
		order(app.StatusOpen, app.StatusAgreed, app.StatusRemote, app.StatusBlocked, app.StatusUnavailable)
	case "Host Access":
		for _, h := range m.homeHostRows() {
			group := "Closed"
			if h.Open {
				group = "Open"
			}
			add(group, drillItem{label: term.Clean(h.VM + " " + h.Kind + " " + h.Target), note: group, to: at("Host", hostKey(h), screenNetwork, "Host Access")})
		}
		order("Open", "Closed")
	case "Forwards":
		for _, f := range d.Forwards {
			add("Forwards", drillItem{label: term.Clean(f.Name + " port " + f.Port), note: term.Clean(app.ForwardState(f.State) + ", listening on " + f.Listen),
				to: at("Forward", fwdKey(f), screenNetwork, "Forwards")})
		}
	case "Images":
		for _, im := range d.Images {
			group, note := "Usable", ""
			if im.Error != "" {
				group, note = "Not Usable", term.UpperFirst(im.Error)
			} else {
				note = m.imageUseNote(im.Name)
			}
			add(group, drillItem{label: term.Clean(im.Name), note: term.Clean(note), to: at("Image", im.Name, screenAssets, "Images")})
		}
		order("Usable", "Not Usable")
	case "Guest Kernels":
		for _, k := range d.Kernels {
			if k.Kind == "gpu" && k.Error == "not found" {
				continue // an optional kernel that is absent is not counted
			}
			group, note := "Custom", app.Dash(k.Version)
			switch {
			case k.Error != "":
				group, note = "Need Attention", term.UpperFirst(k.Error)
			case k.Label == "managed":
				group = "Trusted"
			}
			add(group, drillItem{label: k.Kind, note: term.Clean(note), to: at("Kernel", k.Kind, screenAssets, "Kernels")})
		}
		order("Trusted", "Custom", "Need Attention")
	case "Policies":
		for _, p := range d.Policies {
			group, note := "Valid", term.Clean(p.Dir)
			if p.Pol == nil {
				group = "Not Valid"
				note += fmt.Sprintf(", %d %s", len(p.Problems), term.Plural(len(p.Problems), "problem", "problems"))
			}
			add(group, drillItem{label: term.Clean(p.File), note: note, to: at("Policy", p.Path, screenAccess, "Policy Files")})
		}
		order("Valid", "Not Valid")
	case "Secrets":
		for _, s := range d.Secrets {
			group := "Not Encrypted"
			switch {
			case s.Locked:
				group = "Locked"
			case s.Sealed:
				group = "Encrypted"
			}
			add(group, drillItem{label: term.Clean(s.Name), note: term.Clean(app.Dash(string(s.Type))), to: at("Secret", s.Name, screenAccess, "Secrets")})
		}
		order("Encrypted", "Locked", "Not Encrypted")
	case "Vaults":
		for _, v := range d.Vaults {
			group, note := "With a VM", term.HumanBytes(uint64(v.MiB)<<20)
			switch {
			case v.Error != "":
				group, note = "Unreadable", term.UpperFirst(v.Error)
			case !vmExists(m.rep.VMs, v.Name):
				group = "Retained"
			}
			add(group, drillItem{label: term.Clean(v.Name), note: term.Clean(note), to: at("Vault", v.Name, screenAssets, "Vaults")})
		}
		order("With a VM", "Retained", "Unreadable")
	case "Disks":
		for _, dk := range d.Disks {
			group := "With a VM"
			switch {
			case vmExists(m.rep.VMs, dk.Name):
			case dk.Ephemeral:
				group = "Temporary"
			default:
				group = "Retained"
			}
			add(group, drillItem{label: term.Clean(dk.Name), note: term.HumanBytes(dk.Bytes) + ", image " + term.Clean(app.Dash(dk.Image)), to: at("Disk", dk.Name, screenAssets, "Disks")})
		}
		order("With a VM", "Retained", "Temporary")
	case "GPUs":
		for _, c := range d.Cards {
			group := "Held Back"
			switch c.State {
			case helperipc.CardFree, helperipc.CardDirty, helperipc.CardUnbound:
				group = "Free"
			case helperipc.CardHeld:
				group = "In Use"
			case helperipc.CardHost:
				group = "With the Host"
			}
			note := app.Shown(c.State)
			if c.Holder != "" {
				note += ", " + c.Holder
			}
			add(group, drillItem{label: c.Addr, note: term.Clean(note), to: at("GPU", c.Addr, screenHost, "GPUs")})
		}
		order("Free", "In Use", "With the Host", "Held Back")
	}
	return groups
}

// inventoryBreakdown opens the breakdown of the selected Inventory row.
func (m *dashModel) inventoryBreakdown() *app.DashAction {
	rows := m.inventoryRows()
	if m.repSel < 0 || m.repSel >= len(rows) {
		return nil
	}
	l := rows[m.repSel]
	if l.Problem == hostWide {
		m.say(l.Resource+" are host-wide. Press p and choose All to see them", false)
		return nil
	}
	groups := m.breakdown(l.Resource)
	noun := drillNoun[l.Resource]
	total := 0
	for _, g := range groups {
		total += len(g.items)
	}
	if total == 0 {
		m.say("No "+noun[1]+" to show", false)
		return nil
	}
	title := l.Resource
	if !l.Complete {
		title += fmt.Sprintf(" · %d visible, total unknown", total)
	}
	if len(groups) == 1 {
		return m.drillPick(title+" › "+groups[0].label, groups[0])
	}
	var items []menuItem
	for _, g := range groups {
		var names []string
		for _, it := range g.items {
			names = append(names, it.label)
		}
		n := len(g.items)
		items = append(items, menuItem{label: g.label, note: fmt.Sprintf("%d %s: %s", n, term.Plural(n, noun[0], noun[1]), nameList(names, 3))})
	}
	m.askMenu("Breakdown of "+title, items, 0, m.mode, func(i int) *app.DashAction {
		return m.drillPick(title+" › "+groups[i].label, groups[i])
	})
	return nil
}

// drillPick lists the resources of one group; a group of one opens it.
func (m *dashModel) drillPick(title string, g drillGroup) *app.DashAction {
	if len(g.items) == 1 {
		return m.drillOpen(g.items[0])
	}
	var items []menuItem
	for _, it := range g.items {
		items = append(items, menuItem{label: it.label, note: it.note})
	}
	m.askMenu("Breakdown of "+title, items, 0, m.mode, func(i int) *app.DashAction { return m.drillOpen(g.items[i]) })
	return nil
}

// drillOpen opens the section that lists the chosen resource, with it
// selected, or the chosen project's page.
func (m *dashModel) drillOpen(it drillItem) *app.DashAction {
	if it.project != "" {
		m.pushBack()
		m.gotoSection(screenHome, sectionIndex(screenHome, "Projects"))
		return m.openProject(it.project)
	}
	return m.jump(it.to)
}

// chooseAttnView picks what Attention shows: all findings, errors,
// warnings, or those the last read could not check.
func (m *dashModel) chooseAttnView() *app.DashAction {
	n := m.attnTally()
	notes := [numAttnViews]string{
		fmt.Sprintf("%d %s", n[attnAll], term.Plural(n[attnAll], "finding", "findings")),
		fmt.Sprintf("%d %s", n[attnErrors], term.Plural(n[attnErrors], "error", "errors")),
		fmt.Sprintf("%d %s", n[attnWarnings], term.Plural(n[attnWarnings], "warning", "warnings")),
		fmt.Sprintf("%d. Kept From an Earlier Read While a Part Cannot Be Read", n[attnUnchecked]),
	}
	var items []menuItem
	for v := range numAttnViews {
		items = append(items, menuItem{label: attnViewNames[v], note: notes[v]})
	}
	m.askMenu("Show Findings", items, m.attnView, m.mode, func(i int) *app.DashAction {
		m.attnView, m.viewSel[viewAttention] = i, 0
		return nil
	})
	return nil
}

// selectedFinding is the finding selected on Attention.
func (m *dashModel) selectedFinding() (finding, bool) {
	list := m.attnList()
	i := m.viewSel[viewAttention]
	if i < 0 || i >= len(list) {
		return finding{}, false
	}
	return list[i], true
}

// imageUse splits the VMs that use an image into those of the selected
// project and the rest of the host, so a host-wide count is never read as
// the project's. With All selected, every user is here.
func (m *dashModel) imageUse(image string) (here, elsewhere []string) {
	p, scoped := m.scopeProject()
	for _, name := range app.ImageUsers(m.rep.VMs, image) {
		if m.scope.path == "" || scoped && p.IsVMMember(name) {
			here = append(here, name)
		} else {
			elsewhere = append(elsewhere, name)
		}
	}
	return here, elsewhere
}

// imageUseNote is imageUse in a few words: "Used by 2 VMs", or in a project
// "Used by 1 VM here, 2 more on the host".
func (m *dashModel) imageUseNote(image string) string {
	here, elsewhere := m.imageUse(image)
	switch {
	case len(here)+len(elsewhere) == 0:
		return "No VM uses it"
	case m.scope.path == "":
		return fmt.Sprintf("Used by %d %s", len(here), term.Plural(len(here), "VM", "VMs"))
	case len(elsewhere) == 0:
		return fmt.Sprintf("Used by %d %s here", len(here), term.Plural(len(here), "VM", "VMs"))
	case len(here) == 0:
		return fmt.Sprintf("Used by %d %s outside this project", len(elsewhere), term.Plural(len(elsewhere), "VM", "VMs"))
	}
	return fmt.Sprintf("Used by %d %s here, %d more on the host", len(here), term.Plural(len(here), "VM", "VMs"), len(elsewhere))
}

// imageUsers are the VMs that use the image of the selected finding.
func (m *dashModel) imageUsers() []string {
	f, ok := m.selectedFinding()
	if !ok || f.Kind != "Image" || m.rep == nil {
		return nil
	}
	return app.ImageUsers(m.rep.VMs, f.Key)
}

// affectedVMs lists the VMs that use the image of the selected finding, to
// open one of them on Machines. One VM opens at once.
func (m *dashModel) affectedVMs() *app.DashAction {
	users := m.imageUsers()
	if len(users) == 0 {
		return nil
	}
	f, _ := m.selectedFinding()
	g := drillGroup{label: "VMs Using " + f.Name}
	_, elsewhere := m.imageUse(f.Key)
	for _, name := range users {
		v, _ := app.VMOfName(m.rep.VMs, name)
		note := app.Shown(app.State(v))
		if slices.Contains(elsewhere, name) {
			note += ". Outside this project"
		}
		g.items = append(g.items, drillItem{label: app.LabelAndHost(v.Label, v.Name), note: note,
			to: app.AttnItem{Kind: "Machine", Name: term.Clean(name), Key: name, Screen: screenMachines, Section: "All"}})
	}
	if len(g.items) == 1 {
		return m.drillOpen(g.items[0])
	}
	var items []menuItem
	for _, it := range g.items {
		items = append(items, menuItem{label: it.label, note: it.note})
	}
	m.askMenu(g.label, items, 0, m.mode, func(i int) *app.DashAction { return m.drillOpen(g.items[i]) })
	return nil
}

// attentionScreen draws the Attention section: the findings of the
// selection, and under them what the selected one affects and where Enter
// goes.
func (m *dashModel) attentionScreen(w, room int) []string {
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
	list := m.attnList()
	t := m.attnTally()
	// One line counts the findings: all of them, or what the view shows of
	// them and the errors it leaves out.
	sum, style := m.attnSummary(), term.AnsiYellow
	hidden := t[attnErrors]
	if m.attnView != attnAll {
		sum = fmt.Sprintf("%s: %d of %d", attnViewNames[m.attnView], len(list), t[attnAll])
		if m.attnView == attnErrors {
			hidden = 0
		}
		if hidden > 0 {
			sum += fmt.Sprintf(". %d %s not shown. Press f to show all", hidden, term.Plural(hidden, "error", "errors"))
		}
	}
	switch {
	case old:
		style = term.AnsiDim
	case hidden > 0:
		style = term.AnsiRed
	case m.attnView != attnAll:
		style = term.AnsiDim
	}
	if t[attnAll] > 0 {
		top = append(top, say(sum, style)...)
	}
	switch {
	case len(list) == 0 && t[attnAll] > 0:
		return append(top, say("No matching findings. Press f to show all", term.AnsiDim)...)
	case len(list) == 0 && old:
		return append(top, say("Nothing needed attention in that read", term.AnsiDim)...)
	case len(list) == 0 && m.scope.path != "":
		// Clean only on evidence: a check that passed, and every member listed.
		if p, _ := m.scopeProject(); len(p.Members) == 0 {
			return append(top, say("This project has no members yet. Add VMs or files on Projects", term.AnsiDim)...)
		}
		c, _ := m.projectChecked(m.scope.path)
		return append(top, say("Nothing in this project needs attention. Project check passed "+m.set.clock(c.at), term.AnsiGreen)...)
	case len(list) == 0:
		return append(top, say("Nothing needs attention", term.AnsiGreen)...)
	}
	sel := max(min(m.viewSel[viewAttention], len(list)-1), 0)
	var cells [][]tcell
	for _, f := range list {
		level := tcell{f.Level, levelStyle(f.Level)}
		if f.unchecked != "" {
			level = tcell{"Unchecked", term.AnsiYellow}
		}
		row := []tcell{level, {f.Kind, ""}, {f.Name, term.AnsiBold}, {f.Problem, ""}}
		if old {
			for i := range row {
				row[i].style = term.AnsiDim // an older read: no live colours
			}
		}
		cells = append(cells, row)
	}
	return append(top, m.withLines(w, room-len(top), m.findingPreview(list[sel]), func(room int) []string {
		return m.table([]tcol{{head: "LEVEL"}, {head: "KIND", drop: 1}, {head: "NAME", mid: true}, {head: "PROBLEM", last: true}}, cells, sel, w, room)
	})...)
}

// withLines draws a table in the room left above lines of text about the
// selected row: the first paragraph over up to two lines, the others (dim)
// on one line each. With too little room the text is left out, never the
// selected row.
func (m *dashModel) withLines(w, room int, paras []string, build func(room int) []string) []string {
	var text []string
	for i, p := range paras {
		p = strings.TrimSpace(term.Clean(p))
		if p == "" {
			continue
		}
		lines := wrapText(p, max(w-2, 20))
		limit, style := 2, ""
		if i > 0 {
			limit, style = 1, term.AnsiDim
		}
		for j, l := range lines[:min(len(lines), limit)] {
			if j == limit-1 && len(lines) > limit {
				l += " …"
			}
			text = append(text, m.fit([]seg{{" " + l, style}}, w, false, ""))
		}
	}
	troom := room - len(text) - 1
	if len(text) == 0 || troom < 4 {
		return build(room)
	}
	out := build(troom)
	for len(out) < troom {
		out = append(out, "")
	}
	return append(append(out, ""), text...)
}
