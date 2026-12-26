package dashboard

import (
	"strconv"
	"strings"
	"time"

	"scuro/internal/app"
	"scuro/internal/term"
)

// Access › Refusals: what the router refused lately. Enter opens one
// refusal with what it means; f shows the refusals of one VM or one
// destination. The router keeps the last ones of each running VM, and a
// router restart clears them: they are observations, not a log.

// refusalFilterNote says what the list holds when it is filtered.
func (m *dashModel) refusalFilterNote() string {
	var parts []string
	if m.refVM != "" {
		parts = append(parts, "VM "+term.Clean(m.refVM))
	}
	if m.refDest != "" {
		parts = append(parts, "destination "+term.Clean(m.refDest))
	}
	return strings.Join(parts, " · ")
}

// refusalDest splits a refusal's destination into a host and a port.
func refusalDest(dest string) (string, int) {
	i := strings.LastIndexByte(dest, ':')
	if i < 0 {
		return dest, 0
	}
	port, err := strconv.Atoi(dest[i+1:])
	if err != nil {
		return dest, 0
	}
	return dest[:i], port
}

// refusalDetail is Enter on a refusal: when, how often, why, and where to
// look next.
func (m *dashModel) refusalDetail() *app.DashAction {
	rs := m.refusals()
	i := m.viewSel[viewRefusals]
	if i < 0 || i >= len(rs) {
		return nil
	}
	r := rs[i]
	info := []string{
		"VM: " + m.vmShown(r.vm),
		"Destination: " + r.x.Dest,
		"Reason: " + r.x.Reason,
		"Last seen: " + m.set.clock(time.Unix(r.x.At, 0)),
	}
	if r.n > 1 {
		info = append(info, "Times: "+strconv.Itoa(r.n))
	}
	if r.what != "" {
		info = append(info, "", r.what)
	}
	info = append(info, "", "Recent observations, cleared when the router restarts.")
	items := []menuItem{{label: "Back", note: "Return to Refusals"}, {label: "View VM Rules", note: "What " + r.vm + " Can Do Now"}}
	host, port := refusalDest(r.x.Dest)
	route := ""
	for _, x := range m.allRoutes() {
		if x.From == r.vm && x.To == host && x.Port == port {
			route = routeKey(x)
		}
	}
	if route != "" {
		items = append(items, menuItem{label: "View Route", note: r.vm + " → " + r.x.Dest + " in Network"})
	}
	items = append(items, menuItem{label: "Only This VM", note: "Show the Refusals of " + r.vm}, menuItem{label: "Only This Destination", note: "Show the Refusals for " + r.x.Dest})
	m.askMenuInfo("Refusal Details", info, items, 0, modeView, func(j int) *app.DashAction {
		switch items[j].label {
		case "View VM Rules":
			return m.openVMRules(r.vm)
		case "View Route":
			act := m.showRoutesOf(r.vm, modeView)
			for k, x := range m.routeRows() {
				if routeKey(x) == route {
					m.netSel[secRoutes] = k
				}
			}
			return act
		case "Only This VM":
			m.refVM, m.refDest, m.viewSel[viewRefusals] = r.vm, "", 0
		case "Only This Destination":
			m.refVM, m.refDest, m.viewSel[viewRefusals] = "", r.x.Dest, 0
		}
		return nil
	})
	return nil
}

// refusalFilter is f on Refusals: every refusal, or those of the selected
// row's VM or destination. A choice replaces the filter before it.
func (m *dashModel) refusalFilter() {
	rs := m.refusals()
	items := []menuItem{{label: "Every Refusal", note: "All Running VMs, Every Destination"}}
	var vm, dest string
	if i := m.viewSel[viewRefusals]; i >= 0 && i < len(rs) {
		vm, dest = rs[i].vm, rs[i].x.Dest
		items = append(items, menuItem{label: "Only This VM", note: vm}, menuItem{label: "Only This Destination", note: dest})
	}
	m.askMenu("Show Which Refusals?", items, 0, modeView, func(i int) *app.DashAction {
		switch i {
		case 0:
			m.refVM, m.refDest = "", ""
		case 1:
			m.refVM, m.refDest = vm, ""
		case 2:
			m.refVM, m.refDest = "", dest
		}
		m.viewSel[viewRefusals] = 0
		return nil
	})
}
