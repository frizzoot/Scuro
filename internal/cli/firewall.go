package cli

import (
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strconv"
	"strings"

	"scuro/internal/app"
	"scuro/internal/firewall"
	"scuro/internal/netrules"
	"scuro/internal/term"
)

func firewallCmd(args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		switch args[0] {
		case "ls", "allow-host-port", "deny-host-port", "allow-internal", "deny-internal":
			return FirewallEditCmd(args[0], args[1:], stdout, stderr)
		case "refresh":
			return firewallRefreshCmd(args[1:], stdout, stderr)
		}
		fmt.Fprint(stderr, firewallEditUsage)
		return 2
	}
	fs := flag.NewFlagSet("firewall", flag.ContinueOnError)
	fs.Usage = func() {
		fmt.Fprint(stderr, firewallEditUsage)
		WriteFlags(stderr, fs)
	}
	fs.SetOutput(stderr)
	routerUID := fs.Int("router-uid", -1, "uid the scuro daemon runs as")
	vmUIDs := fs.String("vm-uids", "", "per-VM uid `RANGE`, e.g. 64000-64015")
	resolv := fs.String("resolv-conf", "/etc/resolv.conf", "where to read the host's DNS resolvers")
	allowInternal := fs.String("allow-internal", "", "private `RANGES` policies may open with an internal rule, comma separated")
	hostPorts := fs.String("allow-host-ports", "", "`PORTS` of services on this host that policies may open with host_services, comma separated")
	saved := fs.String("saved", "", "settings file from an earlier run; its ports and ranges are kept")
	peersDir := fs.String("peers-dir", app.FirewallPeersDir, "directory with peers.json; the address and port of each paired host are opened for the router")
	peersEnabled := fs.Bool("peers-enabled", true, "include peer endpoints in the generated ruleset")
	settingsOut := fs.String("settings-out", "", "also write the settings behind this ruleset to `FILE`")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	first, last, ok := parseRange(*vmUIDs)
	if !ok || *routerUID < 0 || fs.NArg() != 0 {
		fmt.Fprint(stderr, "Usage: scuro firewall ls\n"+
			"       scuro firewall allow-host-port PORT... | deny-host-port PORT...\n"+
			"       scuro firewall allow-internal RANGE... | deny-internal RANGE...\n"+
			"       scuro firewall -router-uid N -vm-uids FIRST-LAST [-resolv-conf FILE] [-allow-internal CIDR,...]\n"+
			"                      [-allow-host-ports PORT,...] [-saved FILE] [-settings-out FILE]\n")
		return 2
	}
	f, err := os.Open(*resolv)
	if err != nil {
		term.UIErr(stderr, term.ErrText(err))
		return 1
	}
	dns, err := firewall.ParseResolvConf(f)
	f.Close()
	if err != nil {
		term.UIErr(stderr, term.ErrText(err))
		return 1
	}
	var allow []netip.Prefix
	for _, c := range strings.Split(*allowInternal, ",") {
		if c = strings.TrimSpace(c); c == "" {
			continue
		}
		p, err := netip.ParsePrefix(c)
		if err != nil {
			term.UIErr(stderr, fmt.Sprintf("%q is not a range like 10.1.2.0/24", c))
			return 1
		}
		allow = append(allow, p)
	}
	var ports []int
	for _, f := range strings.Split(*hostPorts, ",") {
		if f = strings.TrimSpace(f); f == "" {
			continue
		}
		n, err := strconv.Atoi(f)
		if err != nil {
			term.UIErr(stderr, fmt.Sprintf("%q is not a port number", f))
			return 1
		}
		ports = append(ports, n)
	}
	set := firewall.Settings{RouterUID: *routerUID, VMUIDFirst: first, VMUIDLast: last, HostPorts: ports}
	for _, p := range allow {
		set.Internal = append(set.Internal, p.String())
	}
	if *saved != "" {
		// What an earlier run or `scuro firewall allow-...` opened stays open
		// on a reinstall; only the deny- commands close it.
		if old, err := firewall.LoadSettings(*saved); err == nil {
			set.HostPorts = append(set.HostPorts, old.HostPorts...)
			set.Internal = append(set.Internal, old.Internal...)
		} else if !os.IsNotExist(err) {
			term.UIErr(stderr, term.ErrText(err))
			return 1
		}
	}
	cfg, err := set.Config(dns, netrules.HostNetworks())
	if err != nil {
		term.UIErr(stderr, term.ErrText(err))
		return 1
	}
	if *peersEnabled {
		cfg.Peers = firewall.PeerEndpoints(*peersDir)
	}
	out, err := firewall.Render(cfg)
	if err != nil {
		term.UIErr(stderr, term.ErrText(err))
		return 1
	}
	if *settingsOut != "" {
		if err := os.WriteFile(*settingsOut, set.JSON(), 0o644); err != nil {
			term.UIErr(stderr, term.ErrText(err))
			return 1
		}
	}
	fmt.Fprint(stdout, out)
	return 0
}

func parseRange(s string) (int, int, bool) {
	a, b, ok := strings.Cut(s, "-")
	if !ok {
		return 0, 0, false
	}
	x, err1 := strconv.Atoi(a)
	y, err2 := strconv.Atoi(b)
	return x, y, err1 == nil && err2 == nil
}
