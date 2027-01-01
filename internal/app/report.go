package app

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"scuro/internal/buildinfo"
	"scuro/internal/firewall"
	"scuro/internal/helperipc"
	"scuro/internal/term"
)

// Scopes of a kind of resource: the user's own, or one set for the whole host.
// The machine list is the host's: every user Scuro allows sees it.
const (
	ScopeOwn  = "Own"
	ScopeHost = "Host"
	// ScopeMixed: host-wide settings next to the user's own requests, as in
	// Host Access (the host firewall and what the visible VMs ask for).
	ScopeMixed = "Mixed"
)

// NetScope is the scope of the network rules the daemon showed: the host's
// when they cover every machine, else the user's own. Root sees every rule.
// The machine list is the host's, so a host with no machines has no rules
// that the user does not see.
func NetScope(r *ReportData) (routes, hostAccess string) {
	if r.UID == 0 {
		return ScopeHost, ScopeHost
	}
	shown := map[string]bool{}
	for _, n := range r.Net {
		shown[n.Name] = true
	}
	for _, v := range r.VMs {
		if !shown[v.Name] {
			return ScopeOwn, ScopeMixed
		}
	}
	return ScopeHost, ScopeHost
}

// FullInternetVMs are the names of the machines whose policy in force, or
// saved for the next start, gives full access to any public site.
func FullInternetVMs(net []helperipc.VMNet) []string {
	var names []string
	for _, n := range net {
		if n.FullInternet {
			names = append(names, n.Name)
		}
	}
	return names
}

// ReportData is one read of everything the report shows.
type ReportData struct {
	Kernels []KernelInfo
	Builds  []buildinfo.Component
	User    string
	UID     int
	Host    string
	At      time.Time
	VMs     []helperipc.VMInfo
	// UnreadVMs are saved VMs that exist but cannot be used.
	UnreadVMs []helperipc.Unread
	Net       []helperipc.VMNet
	Images    []helperipc.ImageInfo
	Vaults    []helperipc.VaultInfo
	Disks     []helperipc.DiskInfo
	Cards     []helperipc.GPUCard
	Secrets   []helperipc.TypedSecretInfo
	Policies  []PolFile
	Forwards  []ForwardRow
	Firewall  *firewall.Settings
	Limits    *helperipc.HostLimits
	// Missing names the parts that could not be read, with the reason.
	Missing []string
	// Unread maps a summary row (its Resource) that could not be read, or
	// read only in part, to the reason. Its count is not known.
	Unread map[string]string
}

// unread records that the summary rows could not be read, and why.
func (r *ReportData) unread(why string, resources ...string) {
	if r.Unread == nil {
		r.Unread = map[string]string{}
	}
	for _, res := range resources {
		r.Unread[res] = why
	}
}

// ReportDeps are what the report reads from; tests replace them.
type ReportDeps struct {
	Installed     func(string) (buildinfo.Identity, error)
	Be            Backend
	Forwards      func() ([]ForwardRow, error)
	Firewall      func() (*firewall.Settings, error)
	Policies      func() ([]PolFile, []string)
	Now           func() time.Time
	CachedKernels bool
}

// DaemonDown marks a failure to reach the daemon at all, as opposed to a
// request it refused.
type DaemonDown struct{ Err error }

func (e *DaemonDown) Error() string { return e.Err.Error() }

// ReadReport collects the inventory. The lists every Scuro host has (machines,
// images, vaults, disks) must be readable; the rest is reported as missing
// when it cannot be read, and the report is still printed.
func ReadReport(d ReportDeps) (*ReportData, error) {
	r := &ReportData{UID: os.Getuid(), At: d.Now()}
	r.User = uidName(r.UID)
	r.Host, _ = os.Hostname()
	first := true
	be := func(req helperipc.Request) (*helperipc.Response, error) {
		resp, err := d.Be(req)
		if err != nil && first {
			err = &DaemonDown{err}
		}
		first = false
		return resp, err
	}
	st, err := ReadStorage(be, !d.CachedKernels)
	if err != nil {
		return nil, err
	}
	r.VMs, r.Images, r.Vaults, r.Disks, r.Cards = st.VMs, st.Images, st.Vaults, st.Disks, st.Cards
	r.Kernels, r.UnreadVMs = st.Kernels, st.Unread
	partly := func(what string, list []helperipc.Unread) {
		if len(list) == 0 {
			return
		}
		var why []string
		for _, u := range list {
			why = append(why, term.ErrText(errors.New(u.Problem)))
		}
		r.Missing = append(r.Missing, what+" not all included: "+strings.Join(why, ". "))
		r.unread(strings.Join(why, ". "), what)
	}
	partly("Machines", st.Unread)
	if st.CardsErr != nil {
		r.Missing = append(r.Missing, "GPUs not included: "+term.ErrText(st.CardsErr))
		r.unread(term.ErrText(st.CardsErr), "GPUs")
	}
	get := func(what string, req helperipc.Request, rows ...string) *helperipc.Response {
		resp, err := d.Be(req)
		if err == nil && resp.Error != "" {
			err = errors.New(resp.Error)
		}
		if err != nil {
			r.Missing = append(r.Missing, what+" not included: "+term.ErrText(err))
			r.unread(term.ErrText(err), rows...)
			return &helperipc.Response{}
		}
		return resp
	}
	// Overlap host-local reads (forwards, firewall, policy files) with the
	// remaining daemon RPCs while keeping d.Be single-threaded for test fakes.
	var (
		wg        sync.WaitGroup
		fwds      []ForwardRow
		fwdsErr   error
		fw        *firewall.Settings
		fwErr     error
		pols      []PolFile
		polIssues []string
	)
	wg.Add(3)
	go func() { defer wg.Done(); fwds, fwdsErr = d.Forwards() }()
	go func() { defer wg.Done(); fw, fwErr = d.Firewall() }()
	go func() { defer wg.Done(); pols, polIssues = d.Policies() }()

	r.Net = get("Routes and host access", helperipc.Request{Op: helperipc.OpNetwork}, "Routes", "Host Access").Net
	secrets := get("Secrets", helperipc.Request{Op: helperipc.OpSecretListTyped}, "Secrets")
	r.Secrets = secrets.TypedSecrets
	partly("Secrets", secrets.Unread)
	r.Limits = get("Limits", helperipc.Request{Op: helperipc.OpLimits}).Limits
	wg.Wait()
	r.Forwards = fwds
	if OnlyAddressesMissing(fwdsErr) {
		r.Missing = append(r.Missing, "Forward addresses not included: "+term.ErrText(errors.Unwrap(fwdsErr)))
	} else if fwdsErr != nil {
		r.Missing = append(r.Missing, "Forwards not included: "+term.ErrText(fwdsErr))
		r.unread(term.ErrText(fwdsErr), "Forwards")
	}
	r.Firewall = fw
	if fwErr != nil && !FwUnset(fwErr) {
		r.Missing = append(r.Missing, "Firewall settings not included: "+term.ErrText(fwErr))
		r.unread(term.ErrText(fwErr), "Host Access")
	}
	r.Policies = pols
	if len(polIssues) > 0 {
		r.Missing = append(r.Missing, "Policies not all included: "+strings.Join(polIssues, ". "))
		r.unread(strings.Join(polIssues, ". "), "Policies")
	}
	ReadBuilds(r, d)
	return r, nil
}

// uidName is the login name of uid, or "uid N" when it has none.
func uidName(uid int) string {
	if u, err := LookupUser(strconv.Itoa(uid)); err == nil {
		return u.Username
	}
	return "uid " + strconv.Itoa(uid)
}

// ReportLine is one row of the summary: a kind of resource, how many there
// are, and the breakdown worth knowing at a glance.
//
// Complete is false when the resource could not be read, or read only in
// part: Count is then what was read, not a known total, and Problem says
// why. A zero Count with Complete true is a real zero.
type ReportLine struct {
	Resource string `json:"resource"`
	Count    int    `json:"count"`
	Detail   string `json:"detail"`
	Scope    string `json:"scope"`
	Complete bool   `json:"complete"`
	Problem  string `json:"problem,omitempty"`
}

// CountText is the count as the tables show it: "?" when it is not known.
func (l ReportLine) CountText() string {
	if !l.Complete {
		return "?"
	}
	return strconv.Itoa(l.Count)
}

// tally joins the non-zero parts of a breakdown: "2 running, 1 stopped".
func tally(parts ...any) string {
	var out []string
	for i := 0; i+1 < len(parts); i += 2 {
		if n := parts[i].(int); n > 0 {
			out = append(out, fmt.Sprintf("%d %s", n, parts[i+1].(string)))
		}
	}
	if len(out) == 0 {
		return "-"
	}
	return strings.Join(out, ", ")
}

// ReportSummary counts each kind of resource.
func ReportSummary(r *ReportData) []ReportLine {
	var running, paused, stopped, own, owned int
	for _, v := range r.VMs {
		if v.OwnerUID != nil {
			owned++
			if *v.OwnerUID == r.UID {
				own++
			}
		}
		switch State(v) {
		case helperipc.StateStopped:
			stopped++
		case helperipc.StatePaused:
			paused++
		default:
			running++
		}
	}
	routes := BuildRoutes(r.Net)
	var open, agreed, remote, blocked, unavailable int
	for _, x := range routes {
		switch x.Status {
		case StatusOpen:
			open++
		case StatusAgreed:
			agreed++
		case StatusRemote:
			remote++
		case StatusUnavailable:
			unavailable++
		default:
			blocked++
		}
	}
	machines := tally(running, "running", paused, "paused", stopped, "stopped")
	// The list shows every user's machines. Say how many are this user's
	// when owners are recorded and some are someone else's.
	if owned > 0 && own != len(r.VMs) {
		machines += fmt.Sprintf(", %d own", own)
	}
	hosts := ReportHostRows(r)
	var hostOpen int
	for _, h := range hosts {
		if h.Open {
			hostOpen++
		}
	}
	var usable, imgBytes uint64
	for _, im := range r.Images {
		if im.Error == "" {
			usable++
		}
		imgBytes += im.Bytes
	}
	imgDetail := tally(int(usable), "usable", len(r.Images)-int(usable), "not usable")
	if imgBytes > 0 {
		imgDetail += ", " + term.HumanBytes(imgBytes)
	}
	var valid int
	for _, p := range r.Policies {
		if p.Pol != nil {
			valid++
		}
	}
	var sealed, lockedSecrets int
	for _, s := range r.Secrets {
		switch {
		case s.Locked:
			lockedSecrets++
		case s.Sealed:
			sealed++
		}
	}
	var vaultMiB, vaultPlain, vaultUnreadable int
	for _, v := range r.Vaults {
		if v.Error != "" {
			vaultUnreadable++
			continue
		}
		vaultMiB += v.MiB
		if v.Mode == helperipc.VaultPlain {
			vaultPlain++
		}
	}
	vaultDetail := "-"
	if len(r.Vaults) > 0 {
		vaultDetail = term.HumanBytes(uint64(vaultMiB) << 20)
		if vaultUnreadable > 0 {
			if vaultUnreadable == len(r.Vaults) {
				vaultDetail = "Capacity unknown"
			} else {
				vaultDetail += " known"
			}
		}
		if vaultPlain > 0 {
			vaultDetail += fmt.Sprintf(", %d not encrypted", vaultPlain)
		}
		if vaultUnreadable > 0 {
			vaultDetail += fmt.Sprintf(", %d unreadable", vaultUnreadable)
		}
	}
	var diskBytes uint64
	diskUnreadable := 0
	for _, d := range r.Disks {
		if d.Unreadable {
			diskUnreadable++
			continue
		}
		diskBytes += d.Bytes
	}
	diskDetail := "-"
	if len(r.Disks) > 0 {
		// The size of an unreadable disk is not known: the total is of
		// the others, and says how many it leaves out.
		diskDetail = term.HumanBytes(diskBytes)
		if diskUnreadable > 0 {
			diskDetail += fmt.Sprintf(", %d unreadable", diskUnreadable)
		}
	}
	var free, held, host, other int
	for _, c := range r.Cards {
		switch c.State {
		case helperipc.CardFree, helperipc.CardDirty, helperipc.CardUnbound:
			free++
		case helperipc.CardHeld:
			held++
		case helperipc.CardHost:
			host++
		default:
			other++
		}
	}
	count, kernelDetail := kernelSummary(r.Kernels)
	routeScope, hostScope := NetScope(r)
	lines := []ReportLine{
		{Resource: "Machines", Count: len(r.VMs), Detail: machines, Scope: ScopeHost},
		{Resource: "Routes", Count: len(routes), Detail: tally(open, strings.ToLower(StatusOpen), agreed, strings.ToLower(StatusAgreed), remote, strings.ToLower(StatusRemote), blocked, strings.ToLower(StatusBlocked), unavailable, strings.ToLower(StatusUnavailable)), Scope: routeScope},
		{Resource: "Host Access", Count: len(hosts), Detail: tally(hostOpen, "open", len(hosts)-hostOpen, "closed"), Scope: hostScope},
		{Resource: "Forwards", Count: len(r.Forwards), Detail: "-", Scope: ScopeOwn},
		{Resource: "Images", Count: len(r.Images), Detail: imgDetail, Scope: ScopeHost},
		{Resource: "Guest Kernels", Count: count, Detail: kernelDetail, Scope: ScopeHost},
		{Resource: "Policies", Count: len(r.Policies), Detail: tally(valid, "valid", len(r.Policies)-valid, "not valid"), Scope: ScopeOwn},
		{Resource: "Secrets", Count: len(r.Secrets), Detail: tally(sealed, "encrypted", lockedSecrets, "locked", len(r.Secrets)-sealed-lockedSecrets, "not encrypted"), Scope: ScopeOwn},
		{Resource: "Vaults", Count: len(r.Vaults), Detail: vaultDetail, Scope: ScopeOwn},
		{Resource: "Disks", Count: len(r.Disks), Detail: diskDetail, Scope: ScopeOwn},
		{Resource: "GPUs", Count: len(r.Cards), Detail: tally(free, "free", held, "in use", host, "with the host", other, "held back"), Scope: ScopeHost},
	}
	for i := range lines {
		l := &lines[i]
		why, unread := r.Unread[l.Resource]
		l.Complete, l.Problem = !unread, why
		if unread {
			l.Detail = "Not read completely"
		}
	}
	return lines
}

// ReportHostRows is the Host Access list: what the user's VMs ask to reach on
// this machine's side and what the firewall has open.
func ReportHostRows(r *ReportData) []HostRow { return BuildHostRows(r.Net, r.Firewall) }

// RouteStyle is the colour of a route status.
func RouteStyle(status string) string {
	switch status {
	case StatusOpen, CheckAgreed:
		return term.AnsiGreen
	case StatusBlocked, CheckAmbiguous, StatusUnavailable:
		return term.AnsiYellow
	}
	return ""
}

func kernelSummary(kernels []KernelInfo) (int, string) {
	trusted, custom, bad := 0, 0, 0
	for _, k := range kernels {
		if k.Kind == "gpu" && k.Error == "not found" {
			continue
		}
		switch {
		case k.Error != "":
			bad++
		case k.Label == "managed":
			trusted++
		default:
			custom++
		}
	}
	return trusted + custom, tally(trusted, "trusted", custom, "custom", bad, "need attention")
}

// AttnItem is one thing that needs a look, and where it is listed.
type AttnItem struct {
	Level, Kind, Name, Problem string
	Screen                     int
	Section                    string
	Key                        string
}
