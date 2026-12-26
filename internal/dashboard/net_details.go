package dashboard

import (
	"strconv"
	"strings"

	"scuro/internal/app"
	"scuro/internal/peer"
	"scuro/internal/term"
)

// Enter on Forwards, Peers and Interfaces: one entry in full, Back first,
// with the places it leads to. They only read; closing a forward stays d.

// forwardDetail is Enter on a forward: the local address and the VM port
// it leads to.
func (m *dashModel) forwardDetail() *app.DashAction {
	i := m.netSel[secForwards]
	if i < 0 || i >= len(m.fwds) {
		return nil
	}
	f := m.fwds[i]
	who := "Scuro cannot tell whether a program needs a key to use it."
	if f.NeedsKey != nil {
		who = "Every program on this host can use it, without a key."
		if *f.NeedsKey {
			who = "Only programs of this account on this host can use it. It uses its own key."
		}
	}
	info := []string{
		"Local address: " + term.Clean(app.Dash(f.Listen)) + " → " + term.Clean(f.Name) + ":" + term.Clean(f.Port),
		"State: " + term.Clean(app.Dash(app.ForwardState(f.State))),
		who,
	}
	items := []menuItem{{label: "Back", note: "Return to Forwards"}}
	if !m.readOnly {
		items = append(items, menuItem{label: "Close Forward", note: "Stop It. The VM Keeps Running", danger: true})
	}
	if vmExists(m.allVMs, f.Name) {
		items = append(items, menuItem{label: "Open " + f.Name, note: "Show the VM in Machines"})
	}
	unit := f.Unit
	m.askMenuInfo("Forward Details", info, items, 0, modeNet, func(j int) *app.DashAction {
		cur := m.netSel[secForwards]
		if cur < 0 || cur >= len(m.fwds) || m.fwds[cur].Unit != unit {
			m.say("The forward changed while its details were open. Choose it again", true)
			return nil
		}
		switch it := items[j].label; {
		case it == "Close Forward":
			return m.forwardClose()
		case strings.HasPrefix(it, "Open "):
			return m.showInMachines(f.Name, modeNet)
		}
		return nil
	})
	return nil
}

// peerDetail is Enter on a paired host: how it is reached, its key, and
// the local routes that name it.
func (m *dashModel) peerDetail() *app.DashAction {
	i := m.netSel[secPeers]
	if i < 0 || i >= len(m.peers) {
		return nil
	}
	p := m.peers[i]
	via, addr := "Not set", "-"
	if at, ok := strings.CutPrefix(p.Address, peer.SSHScheme); ok {
		via, addr = "SSH", at
	}
	paired := "-"
	if !p.PairedAt.IsZero() {
		paired = p.PairedAt.Local().Format("2006-01-02 15:04")
	}
	var routes []string
	for _, r := range m.allRoutes() {
		if r.Status == app.StatusRemote && (strings.HasSuffix(r.To, "."+p.Name) || strings.HasPrefix(r.From, p.Name+"/")) {
			routes = append(routes, r.From+" → "+r.To+" · TCP "+strconv.Itoa(r.Port))
		}
	}
	info := []string{
		"Peer: " + term.Clean(p.Name),
		"Reached by: " + via,
		"Address: " + term.Clean(addr),
		"Fingerprint: " + term.Clean(p.Fingerprint),
		"Paired: " + paired,
		"Pairing is a trust record. It does not test that the host answers now.",
	}
	switch {
	case !m.netLoaded:
		info = append(info, "Routes: Not read yet")
	case len(routes) == 0:
		info = append(info, "Routes: No VM of this account names it")
	default:
		info = append(info, "Routes: "+term.Clean(strings.Join(routes, ", ")))
	}
	items := []menuItem{{label: "Back", note: "Return to Peers"}}
	if len(routes) > 0 {
		items = append(items, menuItem{label: "View Routes", note: "The Remote Routes in Routes"})
	}
	m.askMenuInfo("Peer Details", info, items, 0, modeNet, func(j int) *app.DashAction {
		if j == 1 {
			m.routeShow, m.routeVM = routeRemote, ""
			m.netSel[secRoutes] = 0
			m.pushBack()
			return m.gotoSection(screenNetwork, sectionIndex(screenNetwork, "Routes"))
		}
		return nil
	})
	return nil
}

// linkDetail is Enter on a host interface.
func (m *dashModel) linkDetail() *app.DashAction {
	i := m.netSel[secLinks]
	if m.host == nil || i < 0 || i >= len(m.host.Links) {
		return nil
	}
	l := m.host.Links[i]
	state, speed := "Down", "Unknown"
	if l.Up {
		state = "Up"
	}
	if l.Mbps > 0 {
		speed = linkSpeed(l.Mbps)
	}
	info := []string{
		"Host interface: " + term.Clean(l.Name),
		"Type: " + term.Clean(l.Kind),
		"State: " + state,
		"Speed: " + speed,
		"Driver: " + term.Clean(app.Dash(l.Driver)),
		"VMs have no network interface. They reach the network only through the router, as their policies allow.",
	}
	m.askMenuInfo("Host Interface Details", info, []menuItem{{label: "Back", note: "Return to Interfaces"}}, 0, modeNet, func(int) *app.DashAction { return nil })
	return nil
}
