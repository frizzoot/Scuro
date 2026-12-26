package dashboard

import (
	"fmt"
	"strings"
	"time"

	"scuro/internal/app"
	"scuro/internal/helperipc"
	"scuro/internal/hostinfo"
	"scuro/internal/peer"
)

// Reads of the daemon and the host (lists, details, logs) are refreshed on a
// timer and when something changes. Two things can go wrong when a read is
// slow: the next tick starts another read of the same thing, and an older
// answer arrives after a newer one and puts the screen back. The gate stops
// both: at most one timer read per source is outstanding, and an answer older
// than one already shown is dropped.
//
// Only reads go through it. A change (stop, apply, ...) is never skipped or
// dropped.

type refreshGate struct {
	seq     uint64
	pending map[string]int       // reads sent and not yet answered, per source
	shown   map[string]uint64    // the newest answer applied, per source
	sent    map[string]time.Time // when the last read of a source was sent
}

func newRefreshGate() *refreshGate {
	return &refreshGate{pending: map[string]int{}, shown: map[string]uint64{}, sent: map[string]time.Time{}}
}

// pollEvery is the shortest time between two timer reads of a source that
// is costly to read: listing forwards starts one systemctl per forward, and
// the inventory is the whole of scuro report. Other sources are read on every
// tick. A read the user asks for (a key, opening a section) and the re-read
// after a VM changes state are not timer reads and go at once.
var pollEvery = map[string]time.Duration{
	opForwards: 10 * time.Second,
	opReport:   10 * time.Second,
	opDetails:  10 * time.Second,
	opDoctor:   60 * time.Second,
	opProjects: 10 * time.Second,
}

// due reports whether a timer read of this source may be sent now.
func (g *refreshGate) due(a app.DashAction, now time.Time) bool {
	d := pollEvery[a.Req.Op]
	if d == 0 {
		return true
	}
	last, ok := g.sent[g.source(a)]
	return !ok || now.Sub(last) >= d
}

// readOps are the requests that only read.
var readOps = map[string]bool{
	helperipc.OpVaultShow:     true,
	helperipc.OpControlStatus: true,
	helperipc.OpList:          true, helperipc.OpInfo: true, helperipc.OpLogs: true,
	helperipc.OpNetwork: true, helperipc.OpSecretListTyped: true,
	helperipc.OpPolicies: true,
	opForwards:           true, opHost: true, opStorage: true, opReport: true,
	opPolicyScan: true, opFirewallState: true, opPeerList: true,
	opDetails: true, opDoctor: true, opProjects: true,
}

// source names what a read is about: the same operation on another VM is
// another source.
func (g *refreshGate) source(a app.DashAction) string {
	if !readOps[a.Req.Op] {
		return ""
	}
	if a.Req.Op == helperipc.OpControlStatus {
		return fmt.Sprintf("%s|%t", a.Req.Op, a.Req.All)
	}
	return a.Req.Op + "|" + a.Req.Name
}

// busy reports whether a read of the same source is still outstanding.
func (g *refreshGate) busy(a app.DashAction) bool {
	k := g.source(a)
	return k != "" && g.pending[k] > 0
}

// stamp numbers a read as it is sent. Every read is answered exactly once, so
// the count of outstanding reads comes back down in accept.
func (g *refreshGate) stamp(a *app.DashAction) {
	k := g.source(*a)
	if k == "" {
		return
	}
	g.seq++
	a.Seq = g.seq
	g.pending[k]++
	g.sent[k] = time.Now()
}

// accept is called when an answer arrives. It reports false for a read that
// a newer answer has already replaced.
func (g *refreshGate) accept(a app.DashAction) bool {
	k := g.source(a)
	if k == "" {
		return true
	}
	if g.pending[k] > 0 {
		g.pending[k]--
	}
	if a.Seq < g.shown[k] {
		return false
	}
	g.shown[k] = a.Seq
	return true
}

// Selection follows the object, not the row number. When a refresh adds or
// removes a row above the selected one, the selection stays on the same
// object (a route, a port, a forward, an image, a vault ...) instead of
// sliding onto its neighbour, where a keypress would then act on the wrong
// thing. VMs, policies, secrets and pools do the same in their own setters.

// keyAt is the key of row i, or "" when there is no such row.
func keyAt(keys []string, i int) string {
	if i >= 0 && i < len(keys) {
		return keys[i]
	}
	return ""
}

// reselect is where the selection goes after a list is replaced: the row
// whose key is want, or else the old row number kept inside the list. found
// says whether the object is still there.
func reselect(keys []string, want string, sel int) (i int, found bool) {
	if want != "" {
		for i, k := range keys {
			if k == want {
				return i, true
			}
		}
	}
	return max(min(sel, len(keys)-1), 0), false
}

// keysOf names each row of a list.
func keysOf[T any](xs []T, key func(T) string) []string {
	out := make([]string, 0, len(xs))
	for _, x := range xs {
		out = append(out, key(x))
	}
	return out
}

// The keys of a route, a host access row and a forward: what a selection
// and a jump from Home hold on to.
func routeKey(r app.RouteRow) string { return fmt.Sprintf("%s>%s:%d", r.From, r.To, r.Port) }
func hostKey(r app.HostRow) string   { return r.VM + "|" + r.Kind + "|" + r.Target }
func fwdKey(f app.ForwardRow) string { return f.Unit }

// routeEnds are the caller and destination a route key names.
func routeEnds(key string) (from, to string) {
	from, rest, _ := strings.Cut(key, ">")
	if i := strings.LastIndexByte(rest, ':'); i >= 0 {
		rest = rest[:i]
	}
	return from, rest
}

// netKeys names the rows of a Network section.
func (m *dashModel) netKeys(sec int) []string {
	switch sec {
	case secRoutes:
		return keysOf(m.routeRows(), routeKey)
	case secHost:
		return keysOf(m.hostRows(), hostKey)
	case secForwards:
		return keysOf(m.fwds, fwdKey)
	case secPeers:
		return keysOf(m.peers, func(p peer.Peer) string { return p.Name })
	case secLinks:
		if m.host != nil {
			return keysOf(m.host.Links, func(l hostinfo.Link) string { return l.Name })
		}
	}
	return nil
}

// stKeys names the rows of a Storage section.
func (m *dashModel) stKeys(sec int) []string {
	if m.stor == nil {
		return nil
	}
	switch sec {
	case stImages:
		return keysOf(m.stor.Images, func(x helperipc.ImageInfo) string { return x.Name })
	case stVaults:
		return keysOf(m.stor.Vaults, func(x helperipc.VaultInfo) string { return x.Name })
	case stGPUs:
		return keysOf(m.stor.Cards, func(x helperipc.GPUCard) string { return x.Addr })
	case stKernels:
		return keysOf(m.stor.Kernels, func(x app.KernelInfo) string { return x.Path })
	case stDrives:
		if m.host != nil {
			return keysOf(m.host.S.Drives, func(x hostinfo.Drive) string { return x.Name })
		}
		return nil
	}
	return keysOf(m.stor.Disks, func(x helperipc.DiskInfo) string { return x.Name })
}

// holdSelections runs update (which replaces the data behind the Network and
// Storage lists) and keeps every selection on the object it was on.
func (m *dashModel) holdSelections(update func()) {
	var net [numNetSections]string
	var st [numStSections]string
	for s := range net {
		net[s] = keyAt(m.netKeys(s), m.netSel[s])
	}
	for s := range st {
		st[s] = keyAt(m.stKeys(s), m.stSel[s])
	}
	update()
	for s := range net {
		m.netSel[s], _ = reselect(m.netKeys(s), net[s], m.netSel[s])
	}
	for s := range st {
		m.stSel[s], _ = reselect(m.stKeys(s), st[s], m.stSel[s])
	}
}
