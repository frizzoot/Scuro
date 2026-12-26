package app

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"sort"
	"strings"

	"scuro/internal/firewall"
	"scuro/internal/helperipc"
	"scuro/internal/peer"
)

// RouteRow is one connection between VMs (or from this machine), joined from
// the policies of both ends.
type RouteRow struct {
	From, To string
	Port     int
	Status   string // StatusOpen, StatusAgreed, StatusRemote or StatusBlocked
	Note     string // why it is blocked
	// Fix is the smallest change that unblocks the route, made in the policy
	// of FixVM. It never opens a listen rule to more than the one caller.
	Fix, FixVM string
	// Unavailable is the end whose policy this account cannot read ("from"
	// or "to"): a VM that was removed, that another account manages, or
	// whose policy could not be read. Only the rule in the other end's
	// policy is known, and only that rule can be removed here.
	Unavailable string
}

// listenFix is the change in the callee's policy that lets caller reach port:
// a new listen rule, or the caller added to the rule there is.
func listenFix(caller string, port int, serves bool) string {
	if !serves {
		return fmt.Sprintf(`Add {"port": %d, "from": [%q]} to network.listen`, port, caller)
	}
	return fmt.Sprintf(`Add %q to the "from" list of port %d in network.listen`, caller, port)
}

// routeFix is the change in the caller's policy that adds its route.
func routeFix(callee string, port int) string {
	return fmt.Sprintf(`Add {"to": %q, "port": %d} to network.routes`, callee, port)
}

// e2eFix is the change that makes both ends encrypt end to end.
const e2eFix = "Remove network.end_to_end, so that encryption is on at both ends"

const (
	StatusRemote  = "Remote"  // permission is local; remote host has not been queried
	StatusOpen    = "Allowed" // both sides agree and both VMs are running. No connection is tested
	StatusAgreed  = "Waiting" // both sides agree; a VM is not running (the note says which)
	StatusBlocked = "Blocked" // one side is missing
	// StatusUnavailable: one end's policy is not available to this account.
	// The rule is in the other end's policy; whether the end exists is not
	// known and never guessed.
	StatusUnavailable = "Unavailable"
)

// Notes of an unavailable end.
const (
	NoteToUnavailable   = "Destination unavailable"
	NoteFromUnavailable = "Caller unavailable"
)

// notRunning names the ends of a route that are not running.
func notRunning(a, b helperipc.VMNet) string {
	switch {
	case !a.Running && !b.Running:
		return a.Name + " and " + b.Name + " are not running"
	case !a.Running:
		return a.Name + " is not running"
	}
	return b.Name + " is not running"
}

// BuildRoutes joins the routes and listen rules of the VMs shown. VMs that are
// not in vms (another user's, or that do not exist) are never described: a
// rule that names one is Unavailable, from the rule alone.
func BuildRoutes(vms []helperipc.VMNet) []RouteRow {
	by := map[string]helperipc.VMNet{}
	for _, v := range vms {
		by[v.Name] = v
	}
	listens := func(callee helperipc.VMNet, port int) (listening, allowed bool, from []string) {
		for _, l := range callee.Listen {
			if l.Port == port {
				listening = true
				from = l.From
			}
		}
		return
	}
	var rows []RouteRow
	seen := map[string]bool{}
	key := func(from, to string, port int) string { return fmt.Sprintf("%s>%s:%d", from, to, port) }
	for _, c := range vms {
		for _, r := range c.Remote {
			rows = append(rows, RouteRow{From: c.Name, To: r.VM + "." + r.Peer, Port: r.Port, Status: StatusRemote, Note: "Remote policy and availability are not verified"})
		}
		for _, r := range c.Routes {
			row := RouteRow{From: c.Name, To: r.To, Port: r.Port}
			seen[key(c.Name, r.To, r.Port)] = true
			t, ok := by[r.To]
			switch {
			case !ok:
				row.Status, row.Note, row.Unavailable = StatusUnavailable, NoteToUnavailable, "to"
			default:
				listening, _, from := listens(t, r.Port)
				allowed := false
				for _, f := range from {
					allowed = allowed || f == c.Name
				}
				switch {
				case !listening:
					row.Status, row.Note = StatusBlocked, t.Name+" does not serve this port"
					row.Fix, row.FixVM = listenFix(c.Name, r.Port, false), t.Name
				case !allowed:
					row.Status, row.Note = StatusBlocked, t.Name+" does not allow "+c.Name
					row.Fix, row.FixVM = listenFix(c.Name, r.Port, true), t.Name
				case c.E2E != t.E2E:
					row.Status, row.Note = StatusBlocked, "End-to-end encryption differs"
					row.Fix, row.FixVM = e2eFix, c.Name
					if !t.E2E {
						row.FixVM = t.Name
					}
				case c.Running && t.Running:
					row.Status = StatusOpen
				default:
					row.Status, row.Note = StatusAgreed, notRunning(c, t)
				}
			}
			rows = append(rows, row)
		}
	}
	for _, t := range vms {
		for _, l := range t.Listen {
			for _, f := range l.From {
				if f == "host" {
					row := RouteRow{From: "host", To: t.Name, Port: l.Port, Status: StatusOpen}
					if !t.Running {
						row.Status, row.Note = StatusAgreed, t.Name+" is not running"
					}
					rows = append(rows, row)
					continue
				}
				if strings.Contains(f, "/") {
					rows = append(rows, RouteRow{From: f, To: t.Name, Port: l.Port, Status: StatusRemote, Note: "Remote caller permission. The connection is not verified"})
					continue
				}
				if seen[key(f, t.Name, l.Port)] {
					continue
				}
				if _, visible := by[f]; !visible {
					rows = append(rows, RouteRow{From: f, To: t.Name, Port: l.Port, Status: StatusUnavailable, Note: NoteFromUnavailable, Unavailable: "from"})
					continue
				}
				rows = append(rows, RouteRow{From: f, To: t.Name, Port: l.Port, Status: StatusBlocked, Note: f + " has no route to it",
					Fix: routeFix(t.Name, l.Port), FixVM: f})
			}
		}
	}
	sort.SliceStable(rows, func(i, j int) bool {
		a, b := rows[i], rows[j]
		if a.From != b.From {
			return a.From < b.From
		}
		if a.To != b.To {
			return a.To < b.To
		}
		return a.Port < b.Port
	})
	return rows
}

// HostRow is one thing a VM asks to reach on this machine's side, or that the
// firewall has open.
type HostRow struct {
	VM     string // "-" when no shown VM asks for it
	Kind   string // "Host port" or "Private range"
	Target string // "8080" or "10.1.2.0/24"
	Open   bool   // the firewall allows it
	// CoveredBy are the firewall ranges that allow a requested range without
	// being that range: closing the request alone would change nothing.
	CoveredBy []string
}

// BuildHostRows lists what the policies ask for next to what the firewall
// allows, plus anything the firewall has open that no shown VM asks for.
func BuildHostRows(vms []helperipc.VMNet, fw *firewall.Settings) []HostRow {
	var open []netip.Prefix
	openPort := map[int]bool{}
	if fw != nil {
		for _, p := range fw.HostPorts {
			openPort[p] = true
		}
		for _, r := range fw.Internal {
			if p, err := netip.ParsePrefix(r); err == nil {
				open = append(open, p.Masked())
			}
		}
	}
	// covering are the firewall ranges that hold the range s, s itself
	// included when it is a rule.
	covering := func(s string) (exact bool, wider []string) {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return false, nil
		}
		p = p.Masked()
		for _, o := range open {
			switch {
			case o == p:
				exact = true
			case o.Bits() <= p.Bits() && o.Contains(p.Addr()):
				wider = append(wider, o.String())
			}
		}
		return exact, wider
	}
	var rows []HostRow
	askedPort, usedRange := map[int]bool{}, map[string]bool{}
	for _, v := range vms {
		for _, p := range v.HostPorts {
			askedPort[p] = true
			rows = append(rows, HostRow{VM: v.Name, Kind: "Host port", Target: fmt.Sprint(p), Open: openPort[p]})
		}
		for _, r := range v.Internal {
			exact, wider := covering(r)
			row := HostRow{VM: v.Name, Kind: "Private range", Target: r, Open: exact || len(wider) > 0}
			if !exact {
				row.CoveredBy = wider
			}
			if p, err := netip.ParsePrefix(r); err == nil {
				usedRange[p.Masked().String()] = true
			}
			for _, w := range wider {
				usedRange[w] = true
			}
			rows = append(rows, row)
		}
	}
	if fw != nil {
		for _, p := range fw.HostPorts {
			if !askedPort[p] {
				rows = append(rows, HostRow{VM: "-", Kind: "Host port", Target: fmt.Sprint(p), Open: true})
			}
		}
		// A range that allows a request, exactly or by holding it, is in use.
		for _, r := range fw.Internal {
			if p, err := netip.ParsePrefix(r); err == nil && usedRange[p.Masked().String()] {
				continue
			}
			rows = append(rows, HostRow{VM: "-", Kind: "Private range", Target: r, Open: true})
		}
	}
	sort.SliceStable(rows, func(i, j int) bool {
		a, b := rows[i], rows[j]
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		if a.Target != b.Target {
			return a.Target < b.Target
		}
		return a.VM < b.VM
	})
	return rows
}

// LoadFirewall reads the host firewall settings (world-readable).
func LoadFirewall() (*firewall.Settings, error) { return firewall.LoadSettings(firewall.SettingsPath) }

func FwUnset(err error) bool { return errors.Is(err, os.ErrNotExist) }

// LoadPeers reads the list of paired hosts. The file is world-readable and
// only the administrator CLI writes it.
func LoadPeers() ([]peer.Peer, error) {
	dir, err := PeerDir()
	if err != nil {
		return nil, err
	}
	st, err := peer.LoadStore(dir)
	if err != nil {
		return nil, err
	}
	return st.Peers, nil
}
