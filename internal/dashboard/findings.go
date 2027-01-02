package dashboard

import (
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"scuro/internal/app"
	"scuro/internal/buildinfo"
	"scuro/internal/helperipc"
	"scuro/internal/term"
)

// Findings are what the Attention section lists, derived once from each
// report the dashboard accepts (not on every key press or redraw). A finding
// has a stable identity: its kind, the key of its resource and a rule code,
// never its wording, level or place in the list. So a refresh keeps the time
// it was first seen this session and the selection on it.
//
// A part of the report that could not be read does not clear the findings it
// would have checked: they stay, marked Unchecked, with the reason, until a
// read of that part says otherwise.

type finding struct {
	app.AttnItem
	rule      string    // what is wrong, as a stable code
	first     time.Time // first seen in this session
	checked   time.Time // the read that last showed it
	unchecked string    // why the last read could not check it; "" when it did
}

func (f finding) id() string { return f.Kind + "\x00" + f.Key + "\x00" + f.rule }

// findingSet is the findings of one report.
type findingSet struct {
	rep  *app.ReportData
	list []finding
}

// findingResource is the summary row whose read checks a kind of finding,
// for the kinds whose part of the report can fail on its own.
var findingResource = map[string]string{"GPU": "GPUs", "Policy": "Policies", "Route": "Routes"}

// The views of Attention, chosen with f.
const (
	attnAll = iota
	attnErrors
	attnWarnings
	attnUnchecked
	numAttnViews
)

var attnViewNames = [numAttnViews]string{"All", "Errors", "Warnings", "Unchecked"}

// findings are the findings of the report in view, derived the first time
// they are asked for after a report is accepted.
func (m *dashModel) findings() []finding {
	if m.rep == nil {
		return nil
	}
	if m.found.rep != m.rep {
		m.found = findingSet{m.rep, deriveFindings(m.rep, m.found.list)}
	}
	return m.found.list
}

// scopeFindings are the findings of the selected project: its own (see
// projectFindings), then those of its resources. Errors first, then
// warnings, then unchecked.
func (m *dashModel) scopeFindings() []finding {
	out := append(m.projectFindings(), keep(m.findings(), func(f finding) bool { return m.inScope(f.AttnItem) })...)
	sort.SliceStable(out, func(i, j int) bool { return findingRank(out[i]) < findingRank(out[j]) })
	return out
}

// attnList is what Attention shows: the findings of the selected project, in
// the view chosen with f.
func (m *dashModel) attnList() []finding {
	return keep(m.scopeFindings(), func(f finding) bool { return attnShows(m.attnView, f) })
}

// projectFindings are what the selected project itself needs: its check,
// when the last one failed or none was read this session, and the VM members
// the report does not list. The report's own parts say nothing of either,
// so without them a project would look clean when it is not.
func (m *dashModel) projectFindings() []finding {
	if m.scope.path == "" || m.rep == nil {
		return nil
	}
	p, ok := m.scopeProject()
	if !ok {
		return nil
	}
	item := func(level, kind, name, key, rule, problem string) finding {
		return finding{AttnItem: app.AttnItem{Level: level, Kind: kind, Name: term.Clean(name), Key: key, Problem: term.Clean(problem),
			Screen: screenHome, Section: "Projects"}, rule: rule, first: m.rep.At, checked: m.rep.At}
	}
	var out []finding
	switch c, ok := m.projectChecked(p.Path); {
	case !ok:
		f := item("Warning", "Project", p.Name, p.Path, "check", "Project check unavailable")
		f.unchecked = "Not read yet. It is read while this project is selected"
		out = append(out, f)
	case emptyProject(c.res):
		// Read whole, with no members yet: nothing to check, and no alarm.
		// Attention says how to add members.
	case c.res.Status != "Pass":
		problem := "Last check failed"
		if c.res.Problem != "" {
			problem += ": " + c.res.Problem
		}
		f := item("Error", "Project", p.Name, p.Path, "check", problem)
		f.first, f.checked = c.at, c.at
		out = append(out, f)
	}
	for _, mem := range p.Members {
		if mem.Kind == "vm" && !vmExists(m.rep.VMs, mem.Name) {
			out = append(out, item("Warning", "Member", mem.Name, p.Path+"\x00"+mem.Name, "missing", "Not among the VMs this account can see"))
		}
	}
	return out
}

// emptyProject: the project file was read, and it lists no members and no
// routes yet. The check says Incomplete for it; a project that could not be
// read has a problem and is never taken for an empty one.
func emptyProject(r app.ProjectResult) bool {
	return r.Problem == "" && r.Status == "Incomplete" && len(r.Members) == 0 && r.Routes == 0
}

// attention is attnList as the items Enter opens.
func (m *dashModel) attention() []app.AttnItem {
	var out []app.AttnItem
	for _, f := range m.attnList() {
		out = append(out, f.AttnItem)
	}
	return out
}

func attnShows(view int, f finding) bool {
	switch view {
	case attnErrors:
		return f.unchecked == "" && f.Level == "Error"
	case attnWarnings:
		return f.unchecked == "" && f.Level == "Warning"
	case attnUnchecked:
		return f.unchecked != ""
	}
	return true
}

// attnTally counts the findings of the selected project in each view.
func (m *dashModel) attnTally() (n [numAttnViews]int) {
	for _, f := range m.scopeFindings() {
		for v := range numAttnViews {
			if attnShows(v, f) {
				n[v]++
			}
		}
	}
	return n
}

// attnSummary is "1 error, 2 warnings": the findings of the selection.
func (m *dashModel) attnSummary() string {
	n := m.attnTally()
	return tallyParts(n[attnErrors], "error", "errors", n[attnWarnings], "warning", "warnings", n[attnUnchecked], "unchecked", "unchecked")
}

// deriveFindings lists what needs a look in report r. prev are the findings
// of the report before, for the time each was first seen and for those r
// could not check.
func deriveFindings(r *app.ReportData, prev []finding) []finding {
	var out []finding
	add := func(level, kind, name, rule, problem string, g int, sec string) {
		out = append(out, finding{AttnItem: app.AttnItem{Level: level, Kind: kind, Name: term.Clean(name), Problem: term.Clean(problem),
			Screen: g, Section: sec, Key: name}, rule: rule, checked: r.At})
	}
	for _, miss := range r.Missing {
		rule, _, _ := strings.Cut(miss, ":") // the part, as the report names it
		add("Error", "Inventory", "-", rule, miss, screenHome, "Inventory")
	}
	for _, v := range r.VMs {
		if app.State(v) != helperipc.StateRunning {
			continue
		}
		if v.Health != helperipc.HealthOK && v.Health != "" && v.Health != helperipc.HealthStarting {
			add("Error", "Machine", v.Name, "health", "Health "+app.Shown(v.Health), screenMachines, "All")
		}
		if is := app.SecurityIssues(v); len(is) > 0 {
			add("Warning", "Machine", v.Name, "protection", joinComma(is), screenMachines, "All")
		}
	}
	for _, u := range r.UnreadVMs {
		add("Error", "Machine", u.Name, "unreadable", term.UpperFirst(u.Problem), screenMachines, "All")
	}
	for _, k := range r.Kernels {
		if k.Error != "" && !(k.Kind == "gpu" && k.Error == "not found") {
			add("Error", "Kernel", k.Kind, "error", term.UpperFirst(k.Error), screenAssets, "Kernels")
		}
	}
	for _, im := range r.Images {
		if im.Error != "" {
			add("Error", "Image", im.Name, "error", term.UpperFirst(im.Error), screenAssets, "Images")
		}
	}
	for _, p := range r.Policies {
		if p.Pol == nil {
			add("Error", "Policy", p.File, "invalid", fmt.Sprintf("Invalid (%d %s)", len(p.Problems), term.Plural(len(p.Problems), "problem", "problems")), screenAccess, "Policy Files")
			out[len(out)-1].Key = p.Path
		}
	}
	for _, x := range app.BuildRoutes(r.Net) {
		if x.Status == app.StatusUnavailable {
			add("Warning", "Route", fmt.Sprintf("%s → %s:%d", x.From, x.To, x.Port), "unavailable", unavailableProblem(x), screenNetwork, "Routes")
			out[len(out)-1].Key = routeKey(x)
		}
	}
	for _, c := range r.Cards {
		switch c.State {
		case helperipc.CardQuarantined:
			add("Error", "GPU", c.Addr, "quarantined", "Quarantined: no VM can use it, because its cleanup is not complete. The journal of scuro-helper has the reason", screenHost, "GPUs")
		case helperipc.CardDirty:
			add("Warning", "GPU", c.Addr, "dirty", "Can still hold data of the previous VM. Scuro wipes it before the next VM uses it", screenHost, "GPUs")
		}
	}
	for _, v := range r.Vaults {
		switch {
		case v.Error != "":
			add("Error", "Vault", v.Name, "unreadable", term.UpperFirst(v.Error), screenAssets, "Vaults")
		case !vmExists(r.VMs, v.Name) && !app.IsUnread(r.UnreadVMs, v.Name):
			add("Warning", "Vault", v.Name, "retained", "Kept, but its VM no longer exists", screenAssets, "Vaults")
		}
	}
	for _, d := range r.Disks {
		if d.Unreadable {
			add("Error", "Disk", d.Name, "unreadable", "Disk record unreadable. Size and reuse are unknown. The journal of scuro-helper has the reason", screenAssets, "Disks")
			continue
		}
		if !d.Ephemeral && !vmExists(r.VMs, d.Name) && !app.IsUnread(r.UnreadVMs, d.Name) {
			add("Warning", "Disk", d.Name, "retained", "Kept, but its VM no longer exists", screenAssets, "Disks")
		}
	}
	for _, c := range r.Builds {
		if c.Status == "different" || c.SourceDiffers {
			label := buildComponentLabel(c.Component)
			if c.VM != "" {
				name := label + " (" + c.VM + ")"
				problem := "Running guest agent differs from the installed host agent"
				if c.Status != "different" {
					problem = "Running guest agent was built from a different release or checkout than the host agent"
				}
				add("Warning", "Build", name, "guest_differs", problem, screenMachines, "All")
				out[len(out)-1].Key = c.VM
				continue
			}
			rule := "host_differs"
			problem := "Running service binary differs from the installed build (restart required)"
			if c.Status != "different" {
				rule = "host_source_differs"
				problem = "Running service was built from a different release or checkout than this CLI"
			}
			add("Warning", "Build", label, rule, problem, screenHost, "Overview")
			out[len(out)-1].Key = c.Component
		}
	}

	firsts := map[string]time.Time{}
	for _, f := range prev {
		firsts[f.id()] = f.first
	}
	seen := map[string]bool{}
	for i := range out {
		out[i].first = r.At
		if t, ok := firsts[out[i].id()]; ok {
			out[i].first = t
		}
		seen[out[i].id()] = true
	}
	// A finding this read has no usable result for stays, with the reason:
	// only a check that passed clears it.
	for _, f := range prev {
		if seen[f.id()] {
			continue
		}
		if v, why := checkVerdict(r, f); v == verdictPending {
			f.unchecked = why
			out = append(out, f)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return findingRank(out[i]) < findingRank(out[j]) })
	return out
}

// unavailableProblem says which policy still holds the rule of an
// unavailable route: the end this account can read.
func unavailableProblem(x app.RouteRow) string {
	if x.Unavailable == "from" {
		return x.Note + ". The policy of " + x.To + " still lets " + x.From + " in"
	}
	return x.Note + ". The policy of " + x.From + " still names " + x.To
}

// findingRank orders findings: errors, warnings, then unchecked.
func findingRank(f finding) int {
	switch {
	case f.unchecked != "":
		return 2
	case f.Level == "Error":
		return 0
	}
	return 1
}

// Verdicts of the check behind a finding, on a later report.
const (
	verdictFails   = iota // the problem is still there
	verdictPasses         // checked, and the problem is gone
	verdictPending        // no usable result: the finding stays, unchecked
	verdictGone           // the check does not apply now
)

// checkVerdict is what report r says of the check that made f: the tests
// deriveFindings applies, for that one resource and rule. Only a result that
// can be compared passes; a part of the report not read, a VM whose health
// is not known yet or builds that could not be compared leave it pending.
func checkVerdict(r *app.ReportData, f finding) (int, string) {
	if res := findingResource[f.Kind]; res != "" {
		why, unread := r.Unread[res]
		read := f.Kind == "Policy" && slices.ContainsFunc(r.Policies, func(p app.PolFile) bool { return p.Path == f.Key })
		if unread && !read {
			return verdictPending, why
		}
	}
	verdict := func(fails bool) (int, string) {
		if fails {
			return verdictFails, ""
		}
		return verdictPasses, ""
	}
	gone := "Not listed"
	switch f.Kind {
	case "Inventory":
		return verdict(slices.ContainsFunc(r.Missing, func(s string) bool {
			rule, _, _ := strings.Cut(s, ":")
			return rule == f.rule
		}))
	case "Machine":
		v, ok := app.VMOfName(r.VMs, f.Key)
		switch {
		case !ok:
			return verdictGone, gone
		case app.State(v) != helperipc.StateRunning:
			return verdictGone, "Not running"
		case f.rule == "protection":
			return verdict(len(app.SecurityIssues(v)) > 0)
		case v.Health == "" || v.Health == helperipc.HealthStarting:
			return verdictPending, "Awaiting health result"
		}
		return verdict(v.Health != helperipc.HealthOK)
	case "Kernel":
		for _, k := range r.Kernels {
			if k.Kind == f.Key {
				return verdict(k.Error != "" && !(k.Kind == "gpu" && k.Error == "not found"))
			}
		}
	case "Image":
		for _, im := range r.Images {
			if im.Name == f.Key {
				return verdict(im.Error != "")
			}
		}
	case "Policy":
		for _, p := range r.Policies {
			if p.Path == f.Key {
				return verdict(p.Pol == nil)
			}
		}
	case "GPU":
		for _, c := range r.Cards {
			if c.Addr == f.Key {
				return verdict(c.State == helperipc.CardQuarantined && f.rule == "quarantined" || c.State == helperipc.CardDirty && f.rule == "dirty")
			}
		}
	case "Vault":
		for _, v := range r.Vaults {
			if v.Name == f.Key {
				if f.rule == "retained" {
					return verdict(v.Error == "" && !vmExists(r.VMs, v.Name))
				}
				return verdict(v.Error != "")
			}
		}
	case "Disk":
		for _, d := range r.Disks {
			if d.Name == f.Key {
				if d.Ephemeral {
					return verdictGone, "Temporary now"
				}
				return verdict(!vmExists(r.VMs, d.Name))
			}
		}
	case "Route":
		for _, x := range app.BuildRoutes(r.Net) {
			if routeKey(x) == f.Key {
				return verdict(x.Status == app.StatusUnavailable)
			}
		}
	case "Build":
		var hostAgent, cliRunning *buildinfo.Identity
		for _, b := range r.Builds {
			if b.VM != "" {
				continue
			}
			switch b.Component {
			case "host_agent":
				hostAgent = b.Installed
			case "command_line":
				cliRunning = b.Running
			}
		}
		for _, c := range r.Builds {
			if !buildMatchesFinding(c, f) {
				continue
			}
			if f.rule == "guest_differs" {
				switch {
				case c.Status == "stopped" || c.Status == "not_applicable":
					return verdictGone, "Not running"
				case c.Status == "different" || c.SourceDiffers:
					return verdictFails, ""
				case c.Status == "reported" && c.Running != nil && hostAgent != nil:
					if same, known := buildinfo.SameSource(*hostAgent, *c.Running); known && same {
						return verdictPasses, ""
					}
				}
				return verdictPending, "Comparison unavailable"
			}
			if f.rule == "host_source_differs" {
				switch {
				case c.Status == "different" || c.SourceDiffers:
					return verdictFails, ""
				case c.Running != nil && cliRunning != nil:
					if same, known := buildinfo.SameSource(*cliRunning, *c.Running); known && same {
						return verdictPasses, ""
					}
				}
				return verdictPending, "Comparison unavailable"
			}
			switch {
			case c.Status == "different" || c.SourceDiffers:
				return verdictFails, ""
			case c.Status != "matching":
				return verdictPending, "Comparison unavailable"
			}
			return verdictPasses, ""
		}
	default:
		return verdictGone, "Not checked"
	}
	return verdictGone, gone
}

// findingPreview is what the selected finding affects and where Enter goes,
// in sentences for the lines under the list.
func (m *dashModel) findingPreview(f finding) []string {
	r := m.rep
	var what string
	switch f.Kind {
	case "Inventory":
		what = f.Problem + ". The counts of that part are not known"
	case "Machine":
		if v, ok := app.VMOfName(r.VMs, f.Key); ok {
			what = "Running VM " + app.LabelAndHost(v.Label, v.Name)
			if v.Image != "" {
				what += ", image " + term.Clean(v.Image)
			}
			if f.rule == "protection" {
				what += ". Not active: " + f.Problem
			}
		}
	case "Image":
		here, elsewhere := m.imageUse(f.Key)
		switch {
		case len(here)+len(elsewhere) == 0:
			what = f.Problem + ". No VM uses this image"
		case m.scope.path == "":
			what = fmt.Sprintf("%s. %d %s this image: %s. Check it before their next start", f.Problem,
				len(here), term.Plural(len(here), "VM uses", "VMs use"), term.Clean(nameList(here, 3)))
		default:
			// The image is the host's: say which users are this project's.
			what = f.Problem + ". In this project: " + term.Clean(app.Dash(nameList(here, 3)))
			if len(elsewhere) > 0 {
				what += fmt.Sprintf(". Host usage: %d more %s", len(elsewhere), term.Plural(len(elsewhere), "VM", "VMs"))
			}
		}
	case "Kernel":
		for _, k := range r.Kernels {
			if k.Kind == f.Key {
				what = f.Problem + ". File " + term.Clean(app.HomeShort(k.Path))
			}
		}
	case "Policy":
		for _, p := range r.Policies {
			if p.Path == f.Key {
				what = "In " + term.Clean(p.Dir)
				if len(p.Problems) > 0 {
					what += ". " + term.Clean(p.Problems[0])
					if more := len(p.Problems) - 1; more > 0 {
						what += fmt.Sprintf(". %d more on the policy page", more)
					}
				}
			}
		}
	case "GPU":
		for _, c := range r.Cards {
			if c.Addr == f.Key && c.Holder != "" {
				what = f.Problem + ". Last held by " + term.Clean(c.Holder)
			}
		}
	case "Vault":
		for _, v := range r.Vaults {
			if v.Name == f.Key && f.rule == "retained" {
				what = "Size " + term.HumanBytes(uint64(v.MiB)<<20) + ". A kept vault can contain important data"
			}
		}
	case "Disk":
		for _, d := range r.Disks {
			if d.Name == f.Key {
				what = "Size " + term.HumanBytes(d.Bytes) + ", image " + term.Clean(app.Dash(d.Image))
			}
		}
	case "Route":
		for _, x := range app.BuildRoutes(r.Net) {
			if routeKey(x) == f.Key && x.Status == app.StatusUnavailable {
				gone := x.To
				if x.Unavailable == "from" {
					gone = x.From
				}
				what = f.Problem + ". " + term.Clean(gone) + " was removed, is managed by another account, or its policy could not be read"
			}
		}
	case "Build":
		for _, c := range r.Builds {
			if buildMatchesFinding(c, f) {
				what = f.Problem
				if c.Note != "" {
					what += ". " + term.Clean(term.UpperFirst(c.Note))
				} else if c.VM != "" {
					what += ". The VM reported this build, and attestation did not verify it"
				}
			}
		}
	}
	if what == "" {
		what = f.Problem
	}
	when := "First seen " + m.set.clock(f.first) + " · Last checked " + m.set.clock(f.checked)
	if f.unchecked != "" {
		when = "Not checked since " + m.set.clock(f.checked) + ": " + term.Clean(f.unchecked)
	}
	if f.Screen >= 0 && !(f.Screen == screenHome && f.Section == "Inventory") {
		when += " · Opens " + screenNames[f.Screen] + " › " + f.Section
		if m.scope.path != "" && f.Screen != screenHome {
			when += ", all of the host" // the destination is not filtered
		}
	}
	return []string{what, when}
}

// buildComponentLabel turns internal build component identifiers into
// readable names for Attention rows.
func buildComponentLabel(component string) string {
	switch component {
	case "guest_agent":
		return "Guest Agent"
	case "daemon_router":
		return "Daemon Router"
	case "command_line":
		return "CLI"
	case "helper":
		return "Root Helper"
	case "host_agent":
		return "Host Agent"
	}
	return term.UpperFirst(strings.ReplaceAll(component, "_", " "))
}

func buildMatchesFinding(c buildinfo.Component, f finding) bool {
	if f.rule == "guest_differs" {
		return c.VM != "" && c.Component == "guest_agent" && c.VM == f.Key
	}
	return c.VM == "" && c.Component == f.Key
}

// nameList is up to n names, then how many more.
func nameList(names []string, n int) string {
	if len(names) <= n {
		return strings.Join(names, ", ")
	}
	return strings.Join(names[:n], ", ") + fmt.Sprintf(" and %d more", len(names)-n)
}
