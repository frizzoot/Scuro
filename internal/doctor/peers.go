package doctor

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"

	"scuro/internal/firewall"
	"scuro/internal/peer"
)

// peerChecks checks paired hosts and, when requested, checks setup before pairing.
func (e *Env) peerChecks() []Result {
	st, err := peer.LoadStore(e.path("/var/lib/scuro"))
	if err != nil {
		return []Result{{Level: Warn, Msg: "The paired hosts file is unreadable: " + err.Error(), Hint: "Keep /var/lib/scuro/peers.json. Ask an administrator to examine its owner, permissions and JSON, then restore a known good copy"}}
	}
	if len(st.Peers) == 0 && !e.CheckPeers {
		return nil
	}
	var out []Result
	out = append(out, Result{Level: OK, Msg: fmt.Sprintf("%d paired %s", len(st.Peers), plural(len(st.Peers), "host", "hosts")), Hint: ""})
	if e.Run != nil {
		start := strings.TrimSpace(e.run("systemctl", "show", "--property=ExecStart", "--value", "scuro.service"))
		if strings.Contains(start, "argv[]=") || strings.HasPrefix(start, "ExecStart=") {
			if hasFlag(start, "-peers") {
				out = append(out, Result{Level: OK, Msg: "The configured daemon command enables peering", Hint: ""})
			} else {
				out = append(out, Result{Level: Warn, Msg: "Scuro is not started with peers on in the effective service configuration", Hint: "Run sudo scuro peer enable with all VMs stopped"})
			}
		} else if e.CheckPeers {
			out = append(out, Result{Level: Warn, Msg: "Could not read the effective Scuro service command", Hint: "Check systemctl show scuro.service -p ExecStart"})
		}
	}
	if e.PeerIdentity != nil {
		if err := e.PeerIdentity(); err != nil {
			out = append(out, Result{Level: Warn, Msg: "Peer identity unavailable: " + err.Error(), Hint: "Preserve the original peer-identity.key and peers.json. Check sudo journalctl -u scuro-helper -b before restoring from backup. A new key changes the fingerprint"})
		} else {
			out = append(out, Result{Level: OK, Msg: "The helper's peer identity matches the published public key", Hint: ""})
		}
	}
	var allowed []netip.Prefix
	if fs, err := firewall.LoadSettings(e.path("/etc/scuro/firewall.json")); err == nil {
		for _, r := range fs.Internal {
			if p, err := netip.ParsePrefix(r); err == nil {
				allowed = append(allowed, p)
			}
		}
	}
	// An installed unit alone does not mean the watcher is running.
	_, markerErr := os.Stat(e.path("/etc/scuro/peers.disabled"))
	watcherActive := e.Run != nil && strings.TrimSpace(e.run("systemctl", "is-active", "scuro-firewall-refresh.path")) == "active"
	auto := watcherActive && os.IsNotExist(markerErr)
	if e.CheckPeers {
		if e.Run != nil && strings.TrimSpace(e.run("systemctl", "is-active", "scuro-firewall.service")) != "active" {
			out = append(out, Result{Level: Warn, Msg: "Scuro firewall service is inactive", Hint: "Inspect systemctl status scuro-firewall.service"})
		}
		switch {
		case markerErr == nil:
			out = append(out, Result{Level: Warn, Msg: "The peer firewall is disabled by /etc/scuro/peers.disabled", Hint: "Run sudo scuro peer enable if this host should accept peers"})
		case !os.IsNotExist(markerErr):
			out = append(out, Result{Level: Warn, Msg: "Could not check the peer firewall disable marker", Hint: "Inspect the settings for scuro-firewall-refresh.service"})
		case watcherActive:
			out = append(out, Result{Level: OK, Msg: "The peer firewall watcher is active", Hint: ""})
		default:
			out = append(out, Result{Level: Warn, Msg: "Automatic peer firewall refresh is inactive", Hint: "Check scuro-firewall-refresh.path and the peering setup in docs/peers.md"})
		}
	}
	for _, p := range st.Peers {
		host, ok := peerHost(p)
		if !ok {
			continue // paired by connecting here: no address to call
		}
		a, err := netip.ParseAddr(host)
		if err != nil || !(a.IsPrivate() || a.IsLinkLocalUnicast()) {
			continue
		}
		covered := auto
		for _, r := range allowed {
			covered = covered || r.Contains(a)
		}
		if !covered {
			out = append(out, Result{Level: Warn, Msg: fmt.Sprintf("The configured firewall has no confirmed route to %s (%s)", p.Name, p.Address), Hint: "Check peer reachability with scuro peer ping " + p.Name + " and see docs/peers.md"})
		}
	}
	return out
}

// peerHost is the host the daemon dials for p, from a HOST:PORT or ssh://
// address.
func peerHost(p peer.Peer) (string, bool) {
	if strings.HasPrefix(p.Address, peer.SSHScheme) {
		t, err := peer.ParseSSH(p.Address)
		return t.Host, err == nil
	}
	host, _, err := net.SplitHostPort(p.Address)
	return host, err == nil
}

func hasFlag(unit, flag string) bool {
	enabled := false
	for _, f := range strings.Fields(unit) {
		if strings.HasPrefix(f, "--") {
			f = f[1:]
		}
		if f == flag {
			enabled = true
		} else if v, ok := strings.CutPrefix(f, flag+"="); ok {
			enabled, _ = strconv.ParseBool(v)
		}
	}
	return enabled
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}
