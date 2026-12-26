package app

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"scuro/internal/policy"
	"scuro/internal/term"
)

// PolicyEnd is one policy file in a route check, under the name of the VM
// that is to use it.
type PolicyEnd struct {
	VM   string
	File string
	Pol  *policy.Policy
}

// RouteCheck is one route between policy files, checked from the files
// alone: no VM needs to exist, and no connection is made.
type RouteCheck struct {
	From   string `json:"from"`
	To     string `json:"to"`
	Port   int    `json:"port"`
	Status string `json:"status"` // CheckAgreed, StatusBlocked, CheckUnknown or StatusRemote
	Note   string `json:"note,omitempty"`
	// Fix is the smallest edit that lets the route work, made in FixFile. It
	// never widens a listen rule beyond the one caller.
	Fix     string `json:"fix,omitempty"`
	FixFile string `json:"fix_file,omitempty"`
	// LocalPorts are the guest ports that lead to the route in the caller.
	LocalPorts []int `json:"local_ports,omitempty"`
}

const (
	CheckAgreed  = "Agreed"  // both files allow the route
	CheckUnknown = "Unknown" // the other end is not among the files checked
	// CheckAmbiguous: several files name the other end, and none is chosen.
	CheckAmbiguous = "Ambiguous"
)

// CheckRoutes joins the routes and listen rules of the policies in ends, each
// under its VM name. Listen rules for this host are left out: they need no
// second policy. A caller outside the files that a refused route's note
// already names ("db allows backup, not web") gets no row of its own.
func CheckRoutes(ends []PolicyEnd) []RouteCheck { return checkRoutes(ends, true) }

// checkRoutes is CheckRoutes. Without collapse, every caller has a row: a
// project check compares each one with the project.
func checkRoutes(ends []PolicyEnd, collapse bool) []RouteCheck {
	by := map[string]PolicyEnd{}
	for _, e := range ends {
		by[e.VM] = e
	}
	listen := func(t PolicyEnd, port int) (bool, []string) {
		for _, l := range t.Pol.Network.Listen {
			if l.Port == port {
				return true, l.From
			}
		}
		return false, nil
	}
	var rows []RouteCheck
	seen := map[string]bool{}
	refused := map[string]bool{} // listen rules that refuse a caller among the files
	key := func(from, to string, port int) string { return fmt.Sprintf("%s>%s:%d", from, to, port) }
	for _, c := range ends {
		n := c.Pol.Network
		for _, r := range n.Remote {
			rows = append(rows, RouteCheck{From: c.VM, To: r.VM + "." + r.Peer, Port: r.Port, Status: StatusRemote,
				Note: "The policy on the other host is not checked"})
		}
		for _, r := range n.Routes {
			row := RouteCheck{From: c.VM, To: r.To, Port: r.Port}
			for _, lp := range n.LocalPorts {
				if lp.To == r.To && lp.Port == r.Port {
					row.LocalPorts = append(row.LocalPorts, lp.Local)
				}
			}
			seen[key(c.VM, r.To, r.Port)] = true
			t, ok := by[r.To]
			if !ok {
				row.Status, row.Note = CheckUnknown, r.To+" is not among the files checked"
				rows = append(rows, row)
				continue
			}
			serves, from := listen(t, r.Port)
			allowed := false
			var others []string
			for _, f := range from {
				allowed = allowed || f == c.VM
				if f != c.VM {
					others = append(others, f)
				}
			}
			switch {
			case !serves:
				row.Status, row.Note = StatusBlocked, fmt.Sprintf("%s does not serve port %d", t.VM, r.Port)
				row.Fix, row.FixFile = listenFix(c.VM, r.Port, false), t.File
			case !allowed:
				refused[key("", t.VM, r.Port)] = true
				row.Status, row.Note = StatusBlocked, t.VM+" does not allow "+c.VM
				if len(others) > 0 {
					row.Note = fmt.Sprintf("%s allows %s, not %s", t.VM, strings.Join(others, ", "), c.VM)
				}
				row.Fix, row.FixFile = listenFix(c.VM, r.Port, true), t.File
			case n.EndToEndOn() != t.Pol.Network.EndToEndOn():
				row.Status, row.Note = StatusBlocked, "End-to-end encryption differs"
				off := c
				if !t.Pol.Network.EndToEndOn() {
					off = t
				}
				row.Fix, row.FixFile = e2eFix, off.File
			default:
				row.Status = CheckAgreed
			}
			rows = append(rows, row)
		}
	}
	for _, t := range ends {
		for _, l := range t.Pol.Network.Listen {
			for _, f := range l.From {
				switch {
				case f == policy.PeerHost || seen[key(f, t.VM, l.Port)]:
					continue
				case strings.Contains(f, "/"):
					rows = append(rows, RouteCheck{From: f, To: t.VM, Port: l.Port, Status: StatusRemote,
						Note: "The policy on the other host is not checked"})
					continue
				}
				c, ok := by[f]
				if !ok {
					if !collapse || !refused[key("", t.VM, l.Port)] {
						rows = append(rows, RouteCheck{From: f, To: t.VM, Port: l.Port, Status: CheckUnknown,
							Note: f + " is not among the files checked"})
					}
					continue
				}
				rows = append(rows, RouteCheck{From: f, To: t.VM, Port: l.Port, Status: StatusBlocked,
					Note: f + " has no route to " + t.VM, Fix: routeFix(t.VM, l.Port), FixFile: c.File})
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

// LocalText names the guest ports that lead to the route in the caller:
// "Local port 15432 in web", or "" when there are none.
func (r RouteCheck) LocalText() string {
	if len(r.LocalPorts) == 0 {
		return ""
	}
	var ports []string
	for _, p := range r.LocalPorts {
		ports = append(ports, strconv.Itoa(p))
	}
	return fmt.Sprintf("Local %s %s in %s", term.Plural(len(ports), "port", "ports"), strings.Join(ports, ", "), r.From)
}

// CountWord is "1 route" or "3 routes".
func CountWord(n int, one, many string) string {
	return strconv.Itoa(n) + " " + term.Plural(n, one, many)
}
