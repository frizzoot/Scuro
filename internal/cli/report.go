package cli

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"time"

	"scuro/internal/app"
	"scuro/internal/buildinfo"
	"scuro/internal/chansec"
	"scuro/internal/daemon"
	"scuro/internal/helperipc"
	"scuro/internal/policy"
	"scuro/internal/term"
)

// `scuro report` is an inventory: one read of everything the calling user has
// in Scuro, as a summary table and one short table per kind of resource. It
// changes nothing and asks the daemon only what `ps`, `image ls`, `secret ls`,
// `vault ls`, `disk ls` and the dashboard already ask, so each list is
// scoped by the daemon to what this user may see. Secret values are never
// requested: the daemon's secret list carries names and metadata only.

var reportUsage = usageOf("report")

// reportSchema is the schema_version of `scuro report -json`. Version 2: each
// summary row has complete and problem, every list is present ([] when
// empty), and routes to remote peers are counted apart from blocked routes.
const reportSchema = 2

func reportCmd(args []string, stdout, stderr io.Writer) int {
	d := app.ReportDeps{
		Be:       func(r helperipc.Request) (*helperipc.Response, error) { return daemon.Call(app.DaemonSocket, r) },
		Forwards: app.ListForwards,
		Firewall: app.LoadFirewall,
		Policies: func() ([]app.PolFile, []string) { return app.ScanPolicyDirs(app.PolicyDirs()) },
		Now:      time.Now,
	}
	return report(args, d, stdout, stderr)
}

func report(args []string, d app.ReportDeps, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("report", flag.ContinueOnError)
	fs.Usage = func() { fmt.Fprint(stderr, reportUsage) }
	fs.SetOutput(stderr)
	summary := fs.Bool("summary", false, "show the summary table only")
	asJSON := fs.Bool("json", false, "write the inventory as JSON")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		if err == nil {
			fmt.Fprint(stderr, reportUsage)
		}
		return 2
	}
	b := app.UIBusy("Reading the inventory")
	data, err := app.ReadReport(d)
	b.Stop()
	if err != nil {
		var unreachable *app.DaemonDown
		if errors.As(err, &unreachable) {
			app.DaemonUnreachable(stderr, unreachable.Err)
		} else {
			term.UIErr(stderr, term.ErrText(err))
		}
		return 1
	}
	for _, m := range data.Missing {
		term.UIWarn(stderr, "%s", m)
	}
	if *asJSON {
		return writeReportJSON(stdout, stderr, data, !*summary)
	}
	writeReport(stdout, data, !*summary)
	return 0
}

func writeReportJSON(stdout, stderr io.Writer, data *app.ReportData, detail bool) int {
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(reportJSON(data, detail)); err != nil {
		term.UIErr(stderr, "Cannot write the report: "+term.ErrText(err))
		return 1
	}
	return 0
}

// writeReport prints the report: a heading, the summary and, with detail, one
// table per kind of resource that has any.
func writeReport(w io.Writer, r *app.ReportData, detail bool) {
	fmt.Fprintln(w, term.Paint(w, term.AnsiBold, "Scuro Report"))
	term.UIRows(w,
		[2]string{"User", fmt.Sprintf("%s (uid %d)", r.User, r.UID)},
		[2]string{"Host", app.Dash(r.Host)},
		[2]string{"Time", r.At.Format("2006-01-02 15:04")},
	)
	fmt.Fprintln(w)
	fmt.Fprintln(w, term.Paint(w, term.AnsiBold, "Builds"))
	buildTable(r, detail).Print(w)
	for _, c := range r.Builds {
		if c.Note != "" && (detail || c.VM == "") {
			fmt.Fprintf(w, "  %s: %s\n", term.Clean(componentLabel(c)), term.Clean(c.Note))
		}
	}
	fmt.Fprintln(w)
	t := term.NewTable("RESOURCE", "COUNT", "VISIBILITY", "DETAIL")
	t.Cols[1].Right = true
	t.Cols[1].Drop, t.Cols[2].Drop, t.Cols[3].Drop = 0, 1, 2 // the counts stay in a narrow window
	for _, l := range app.ReportSummary(r) {
		style, detail := "", term.AnsiDim
		switch {
		case !l.Complete:
			style, detail = term.AnsiYellow, term.AnsiYellow
		case l.Count == 0:
			style = term.AnsiDim
		}
		t.AddStyled([]string{l.Resource, l.CountText(), l.Scope, l.Detail}, []string{style, style, term.AnsiDim, detail})
	}
	t.Print(w)
	if !detail {
		return
	}
	for _, s := range reportSections(r) {
		if s.t == nil || len(s.t.Cols[0].Cells) == 0 {
			continue
		}
		fmt.Fprintln(w)
		fmt.Fprintln(w, term.Paint(w, term.AnsiBold, s.title))
		s.t.Print(w)
	}
}

type reportSection struct {
	title string
	t     *term.Table
}

// yesNo is a table cell for a true or false fact.
func yesNo(b bool, yes, no string) string {
	if b {
		return yes
	}
	return no
}

// reportSections builds the detail tables, in the order of the summary.
func reportSections(r *app.ReportData) []reportSection {
	c := term.Clean // names and notes come from files and other processes

	vms := term.NewTable("NAME", "STATE", "HEALTH", "UP", "IMAGE", "OWNER", "GPU")
	for _, v := range r.VMs {
		up, hl := "-", "-"
		if app.State(v) != helperipc.StateStopped {
			hl = app.Shown(app.Health(v))
			if v.Started != 0 {
				up = app.FormatUptime(r.At.Unix() - v.Started)
			}
		}
		vms.AddStyled([]string{c(v.Name), app.Shown(app.State(v)), hl, up, c(app.Dash(v.Image)), c(app.Dash(v.Owner)), app.Dash(strings.Join(v.GPUs, ","))},
			[]string{"", app.StateStyle(v), app.HealthStyle(v), "", term.AnsiCyan, "", term.AnsiMagenta})
	}

	routes := term.NewTable("FROM", "TO", "PORT", "STATUS", "NOTE")
	for _, x := range app.BuildRoutes(r.Net) {
		routes.AddStyled([]string{c(x.From), c(x.To), strconv.Itoa(x.Port), x.Status, c(app.Dash(x.Note))},
			[]string{"", "", "", app.RouteStyle(x.Status), term.AnsiDim})
	}

	hosts := term.NewTable("VM", "KIND", "TARGET", "FIREWALL")
	for _, h := range app.ReportHostRows(r) {
		style := term.AnsiYellow
		if h.Open {
			style = term.AnsiGreen
		}
		fw := yesNo(h.Open, "Open", "Closed")
		if len(h.CoveredBy) > 0 {
			fw = "Covered by " + strings.Join(h.CoveredBy, ", ")
		}
		hosts.AddStyled([]string{c(h.VM), h.Kind, c(h.Target), fw}, []string{"", "", "", style})
	}

	full := term.NewTable("VM", "ACCESS")
	for _, name := range app.FullInternetVMs(r.Net) {
		full.AddStyled([]string{c(name), policy.FullInternetNote}, []string{"", term.AnsiYellow})
	}

	fwds := term.NewTable("VM", "PORT", "STATE", "LISTEN")
	for _, f := range r.Forwards {
		fwds.Add(c(f.Name), c(f.Port), c(f.State), c(f.Listen))
	}

	images := term.NewTable("IMAGE", "TIER", "RELEASE", "SIZE", "USED BY")
	for _, im := range r.Images {
		if im.Error != "" {
			images.AddStyled([]string{c(im.Name), "Not usable: " + c(im.Error)}, []string{"", term.AnsiRed})
			continue
		}
		size := "-"
		if im.Bytes > 0 {
			size = term.HumanBytes(im.Bytes)
		}
		images.Add(c(im.Name), c(app.Dash(im.Tier)), app.Shown(releaseText(im)), size, c(app.Dash(strings.Join(app.ImageUsers(r.VMs, im.Name), ", "))))
	}

	pols := term.NewTable("POLICY", "STATUS", "FILE")
	for _, p := range r.Policies {
		status, style := "Valid", ""
		if p.Pol == nil {
			status, style = "Not valid", term.AnsiRed
		}
		pols.AddStyled([]string{c(p.Label()), status, c(p.Dir + "/" + p.File)}, []string{"", style, term.AnsiDim})
	}

	secrets := term.NewTable("NAME", "TYPE", "PROTECTION", "SET", "USED BY")
	for _, s := range r.Secrets {
		style := term.AnsiYellow
		switch {
		case s.Locked:
			style = term.AnsiRed
		case s.Sealed:
			style = ""
		}
		secrets.AddStyled([]string{c(s.Name), s.Type.Label(), app.SecretProtectionLabel(s.Sealed, s.Locked),
			time.Unix(s.Set, 0).Format("2006-01-02 15:04"), c(app.Dash(strings.Join(s.UsedBy, ", ")))}, []string{"", "", style})
	}

	vaults := term.NewTable("NAME", "SIZE", "PROTECTION", "VM")
	for _, v := range r.Vaults {
		if v.Error != "" && v.Name == "" {
			// Records the helper may not name to this user.
			vaults.AddStyled([]string{"Unknown", "?", "Needs attention: records unreadable", "-"}, []string{"", "", term.AnsiYellow})
			continue
		}
		if v.Error != "" {
			vm, vs := app.VMColumn(r.VMs, r.UnreadVMs, v.Name)
			vaults.AddStyled([]string{c(v.Name), "?", "Needs attention: " + c(v.Error), vm}, []string{"", "", term.AnsiYellow, vs})
			continue
		}
		style := ""
		if v.Mode == helperipc.VaultPlain {
			style = term.AnsiYellow
		}
		vm, vs := app.VMColumn(r.VMs, r.UnreadVMs, v.Name)
		vaults.AddStyled([]string{c(v.Name), term.HumanBytes(uint64(v.MiB) << 20), yesNo(v.Mode != helperipc.VaultPlain, "Encrypted", "Not encrypted"), vm},
			[]string{"", "", style, vs})
	}

	disks := term.NewTable("NAME", "SIZE", "IMAGE", "KEPT", "VM")
	for _, d := range r.Disks {
		vm, vs := app.VMColumn(r.VMs, r.UnreadVMs, d.Name)
		if d.Unreadable {
			disks.AddStyled([]string{c(d.Name), "?", "Needs attention: record unreadable", "Unknown", vm}, []string{"", "", term.AnsiYellow, "", vs})
			continue
		}
		disks.AddStyled([]string{c(d.Name), term.HumanBytes(d.Bytes), c(d.Image), yesNo(d.Ephemeral, "Until stop", "Yes"), vm},
			[]string{"", "", term.AnsiCyan, "", vs})
	}

	cards := term.NewTable("ADDRESS", "ID", "STATE", "VM")
	for _, g := range r.Cards {
		cards.Add(c(g.Addr), c(g.ID), cardStateText(g.State), c(app.Dash(g.Holder)))
	}

	kernels := term.NewTable("VERSION", "STATUS", "RELEASE", "KERNEL")
	for _, k := range r.Kernels {
		status := "Trusted publisher"
		if k.Label != "managed" {
			status = "Custom. Publisher not authenticated"
		}
		if k.Error != "" {
			status = "Needs attention"
			if k.Kind == "gpu" && k.Error == "not found" {
				status = "Not installed (optional)"
			}
		}
		release := "-"
		if k.Error == "" && k.Release > 0 {
			release = strconv.FormatUint(k.Release, 10)
		}
		kernels.Add(app.Dash(c(k.Version)), status, release, app.KindLabel(k.Kind))
	}
	return []reportSection{
		{"Guest Kernels", kernels},
		{"Machines", vms}, {"Routes", routes}, {"Host Access", hosts}, {"Full Internet", full}, {"Forwards", fwds},
		{"Images", images}, {"Policies", pols}, {"Secrets", secrets}, {"Vaults", vaults},
		{"Disks", disks}, {"GPUs", cards},
	}
}

// cardStateText says a graphics card's state in the report's words.
func cardStateText(s string) string {
	switch s {
	case helperipc.CardFree:
		return "Free"
	case helperipc.CardHeld:
		return "In use"
	case helperipc.CardDirty:
		return "Free, wipe pending"
	case helperipc.CardQuarantined:
		return "Quarantined"
	case helperipc.CardHost:
		return "With the host"
	case helperipc.CardUnbound:
		return "Unbound"
	}
	return app.Dash(s)
}

// reportPolicy and reportForward are the JSON forms of a policy file and a
// background forward: what the tables show, never a file's text or a key.
type reportPolicy struct {
	Name     string   `json:"name"`
	Path     string   `json:"path"`
	Valid    bool     `json:"valid"`
	Problems []string `json:"problems,omitempty"`
}

type reportForward struct {
	VM     string `json:"vm"`
	Port   string `json:"port"`
	State  string `json:"state"`
	Listen string `json:"listen"`
	// NeedsKey: the forward asks each request for its key. It is absent when
	// that is not known. The path of the key file stays out of the report, which
	// people send to others.
	NeedsKey *bool `json:"needs_key,omitempty"`
}

type reportRoute struct {
	From   string `json:"from"`
	To     string `json:"to"`
	Port   int    `json:"port"`
	Status string `json:"status"`
	Note   string `json:"note,omitempty"`
	Fix    string `json:"fix,omitempty"`
	FixVM  string `json:"fix_vm,omitempty"`
	// Unavailable: "from" or "to", the end whose policy is not available.
	Unavailable string `json:"unavailable,omitempty"`
}

type reportHost struct {
	VM        string   `json:"vm"`
	Kind      string   `json:"kind"`
	Target    string   `json:"target"`
	Open      bool     `json:"open"`
	CoveredBy []string `json:"covered_by,omitempty"`
}

// reportHead is the part of the JSON report that -summary keeps.
type reportHead struct {
	RequiredSecureChannelKeyExchange string                `json:"required_secure_channel_key_exchange"`
	SchemaVersion                    int                   `json:"schema_version"`
	Builds                           []buildinfo.Component `json:"builds"`
	User                             string                `json:"user"`
	UID                              int                   `json:"uid"`
	Host                             string                `json:"host,omitempty"`
	Time                             string                `json:"time"`
	Summary                          []app.ReportLine      `json:"summary"`
	Missing                          []string              `json:"missing"`
}

// reportDoc is the report as JSON: the head and every list, [] when empty. A
// list whose summary row is not complete holds what was read.
type reportDoc struct {
	reportHead
	Kernels    []app.KernelInfo   `json:"kernels"`
	Machines   []helperipc.VMInfo `json:"machines"`
	Routes     []reportRoute      `json:"routes"`
	HostAccess []reportHost       `json:"host_access"`
	// FullInternet names the machines that can send data to any site.
	FullInternet []string                    `json:"full_internet"`
	Forwards     []reportForward             `json:"forwards"`
	Images       []helperipc.ImageInfo       `json:"images"`
	Policies     []reportPolicy              `json:"policies"`
	Secrets      []helperipc.TypedSecretInfo `json:"secrets"`
	Vaults       []helperipc.VaultInfo       `json:"vaults"`
	Disks        []helperipc.DiskInfo        `json:"disks"`
	GPUs         []helperipc.GPUCard         `json:"gpus"`
	// Limits is missing when it could not be read.
	Limits *helperipc.HostLimits `json:"limits,omitempty"`
}

// orEmpty makes a nil list an empty one, so JSON shows [] and not null.
func orEmpty[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}

// reportJSON is the report as JSON: a reportHead with -summary (detail
// false), else a reportDoc.
func reportJSON(r *app.ReportData, detail bool) any {
	head := reportHead{User: r.User, UID: r.UID, Host: r.Host, Time: r.At.UTC().Format(time.RFC3339),
		Summary: app.ReportSummary(r), Missing: orEmpty(r.Missing)}
	head.SchemaVersion = reportSchema
	head.RequiredSecureChannelKeyExchange = chansec.HybridGroup.String()
	for _, c := range r.Builds {
		if detail || c.VM == "" {
			head.Builds = append(head.Builds, c)
		}
	}
	head.Builds = orEmpty(head.Builds)
	if !detail {
		return head
	}
	doc := reportDoc{reportHead: head}
	doc.Machines, doc.Images, doc.Secrets, doc.Vaults, doc.Disks, doc.GPUs = r.VMs, r.Images, r.Secrets, r.Vaults, r.Disks, r.Cards
	doc.Kernels, doc.Limits = r.Kernels, r.Limits
	for _, x := range app.BuildRoutes(r.Net) {
		doc.Routes = append(doc.Routes, reportRoute(x))
	}
	for _, h := range app.ReportHostRows(r) {
		doc.HostAccess = append(doc.HostAccess, reportHost(h))
	}
	doc.FullInternet = orEmpty(app.FullInternetVMs(r.Net))
	for _, f := range r.Forwards {
		doc.Forwards = append(doc.Forwards, reportForward{f.Name, f.Port, f.State, f.Listen, f.NeedsKey})
	}
	for _, p := range r.Policies {
		doc.Policies = append(doc.Policies, reportPolicy{p.Label(), p.Path, p.Pol != nil, p.Problems})
	}
	sort.SliceStable(doc.Policies, func(i, j int) bool { return doc.Policies[i].Name < doc.Policies[j].Name })
	doc.Kernels, doc.Machines, doc.Routes, doc.HostAccess, doc.Forwards = orEmpty(doc.Kernels), orEmpty(doc.Machines), orEmpty(doc.Routes), orEmpty(doc.HostAccess), orEmpty(doc.Forwards)
	doc.Images, doc.Policies, doc.Secrets, doc.Vaults, doc.Disks, doc.GPUs = orEmpty(doc.Images), orEmpty(doc.Policies), orEmpty(doc.Secrets), orEmpty(doc.Vaults), orEmpty(doc.Disks), orEmpty(doc.GPUs)
	return doc
}
