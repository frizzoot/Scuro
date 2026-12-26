package firewall

import (
	"net/netip"
	"strings"
	"testing"
)

func cfg() Config {
	return Config{
		RouterUID: 982, VMUIDFirst: 64000, VMUIDLast: 64015,
		DNS: []netip.Addr{netip.MustParseAddr("127.0.0.53"), netip.MustParseAddr("2001:4860:4860::8888")},
	}
}

func TestRender(t *testing.T) {
	out, err := Render(cfg())
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"delete table inet scuro",
		"meta skuid 64000-64015 counter reject",
		"meta skuid 982 jump router",
		"elements = { 127.0.0.53 }",
		"elements = { 2001:4860:4860::8888 }",
		"169.254.0.0/16",
		"fe80::/10",
		"tcp dport { 53, 853 }",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q", want)
		}
	}
	if strings.Contains(out, "::ffff:0.0.0.0/96") || strings.Contains(out, "::ffff:0:0/96") {
		t.Error("v4-mapped prefix in the IPv6 set")
	}
	// The DNS accept must come before the denied-range reject, or a
	// loopback resolver (systemd-resolved) would be blocked.
	if strings.Index(out, "@dns4") > strings.Index(out, "@denied4 counter reject") {
		t.Error("DNS accept is after the denied-range reject")
	}
	// Packets without a socket owner (IPv6 neighbour discovery) match no
	// skuid test at all, so a negated uid match would send them into the
	// router rules and break the host's IPv6.
	if strings.Contains(out, "skuid !=") {
		t.Error("negated skuid match in the ruleset")
	}
}

func TestRenderRejects(t *testing.T) {
	for name, mod := range map[string]func(*Config){
		"root router":     func(c *Config) { c.RouterUID = 0 },
		"empty range":     func(c *Config) { c.VMUIDLast = c.VMUIDFirst - 1 },
		"router in range": func(c *Config) { c.RouterUID = 64003 },
		"no dns":          func(c *Config) { c.DNS = nil },
	} {
		c := cfg()
		mod(&c)
		if _, err := Render(c); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestParseResolvConf(t *testing.T) {
	in := `# managed by systemd-resolved
nameserver 127.0.0.53
nameserver 127.0.0.53
nameserver fe80::1%eth0
options edns0 trust-ad
search lan
nameserver 1.1.1.1#53, the second one
; nameserver 9.9.9.9
`
	got, err := ParseResolvConf(strings.NewReader(in))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].String() != "127.0.0.53" || got[1].String() != "1.1.1.1" {
		t.Fatalf("got %v", got)
	}
	if _, err := ParseResolvConf(strings.NewReader("nameserver not-an-ip\n")); err == nil {
		t.Fatal("accepted a bad nameserver")
	}
}

func TestRenderAllowAndHostNets(t *testing.T) {
	c := cfg()
	c.Allow = []netip.Prefix{netip.MustParsePrefix("10.1.2.0/24"), netip.MustParsePrefix("fd12:3456::/32")}
	c.HostNets = []netip.Prefix{netip.MustParsePrefix("93.184.216.0/24"), netip.MustParsePrefix("2606:4700:1234::/64")}
	out, err := Render(c)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"elements = { 10.1.2.0/24 }", "elements = { fd12:3456::/32 }", "93.184.216.0/24", "2606:4700:1234::/64", "fib daddr type local"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q", want)
		}
	}
	// Order matters: ports and the host's own addresses are refused before
	// an opened range accepts, and the opened range accepts before the
	// denied ranges (which contain it) reject.
	i := func(s string) int { return strings.Index(out, s) }
	if !(i("denied port") < i("fib daddr type local") && i("fib daddr type local") < i("@allow4 accept") && i("@allow4 accept") < i("@denied4 counter reject")) {
		t.Error("rule order is wrong")
	}
	for _, bad := range []string{"127.0.0.0/8", "169.254.0.0/16", "8.8.8.0/24", "10.0.0.0/7", "100.100.100.0/24"} {
		c := cfg()
		c.Allow = []netip.Prefix{netip.MustParsePrefix(bad)}
		if _, err := Render(c); err == nil {
			t.Errorf("allowed %s", bad)
		}
	}
}

func TestRenderHostPorts(t *testing.T) {
	c := cfg()
	out, err := Render(c)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, "type local tcp dport") {
		t.Error("host ports opened without being asked")
	}
	c.HostPorts = []int{8081, 8080}
	out, err = Render(c)
	if err != nil {
		t.Fatal(err)
	}
	i := func(s string) int { return strings.Index(out, s) }
	if !strings.Contains(out, "fib daddr type local tcp dport { 8080, 8081 } accept") {
		t.Fatalf("no host port rule:\n%s", out)
	}
	// The accept must come after the denied-port reject and before the
	// reject of this host's own addresses.
	if !(i("denied port") < i("tcp dport { 8080, 8081 }") && i("tcp dport { 8080, 8081 }") < i("scuro: this host")) {
		t.Error("rule order is wrong")
	}
	for name, ports := range map[string][]int{"dns": {53}, "dot": {853}, "zero": {0}, "high": {70000}, "twice": {8080, 8080}} {
		c := cfg()
		c.HostPorts = ports
		if _, err := Render(c); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestRenderPeers(t *testing.T) {
	c := cfg()
	c.Peers = []Endpoint{
		{netip.MustParseAddr("10.99.99.21"), 22},
		{netip.MustParseAddr("10.99.99.21"), 22}, // listed twice: written once
		{netip.MustParseAddr("::ffff:10.99.99.21"), 22},
		{netip.MustParseAddr("fd00::5"), 2222},
	}
	out, err := Render(c)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"type ipv4_addr . inet_service",
		"elements = { 10.99.99.21 . 22 }",
		"elements = { fd00::5 . 2222 }",
		"ip daddr . tcp dport @peers4 accept",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q", want)
		}
	}
	if strings.Count(out, "10.99.99.21 . 22") != 1 {
		t.Error("duplicate peer element")
	}
	// The peer accept sits before the denied ranges that would reject the
	// address, and after the rule refusing this host's own addresses.
	if i, j := strings.Index(out, "@peers4 accept"), strings.Index(out, "@denied4 counter reject"); i > j {
		t.Error("peer accept comes after the denied-range reject")
	}
	if i, j := strings.Index(out, "scuro: this host"), strings.Index(out, "@peers4 accept"); i > j {
		t.Error("peer accept comes before the reject of this host's own addresses")
	}
	for _, bad := range []Endpoint{
		{netip.MustParseAddr("169.254.169.254"), 22}, // cloud metadata
		{netip.MustParseAddr("8.8.8.8"), 22},         // not private: already reachable, not listed here
		{netip.MustParseAddr("10.99.99.21"), 0},
		{netip.MustParseAddr("10.99.99.21"), 853}, // DNS-over-TLS
	} {
		c := cfg()
		c.Peers = []Endpoint{bad}
		if _, err := Render(c); err == nil {
			t.Errorf("rendered with peer %+v", bad)
		}
	}
}
