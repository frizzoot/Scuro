package router

import (
	"fmt"
	"io"
	"net/netip"
	"strings"
	"testing"

	"scuro/internal/policy"
	"scuro/internal/proto"
)

const fullPolicy = `{"version":1,"name":"agent","image":{"min_tier":"native"},
 "resources":{"vcpus":1,"memory_mib":64},"gpu":{"mode":"none"},
 "network":{"egress":[{"host":"*","ports":[22,443],"access":"full"}],
  "secrets":[{"name":"gh","env":"GH_TOKEN","hosts":["example.com"],"header":"Authorization","format":"Bearer {secret}"}],
  "connect_rate":{"per_second":100,"burst":100},"inspect_requests_per_minute":6000}}`

// Full access to any public name opens public names on the listed ports, and
// nothing else: no address, no private network, not this host, no other VM.
func TestFullInternetReachesOnlyPublicNames(t *testing.T) {
	h := newHarness(t)
	h.vms["agent"].Policy = mustPolicy(t, fullPolicy)
	h.r.Resolver.(fakeResolver)["inside.example.org"] = []netip.Addr{netip.MustParseAddr("192.168.1.10")}
	h.r.Resolver.(fakeResolver)["meta.example.org"] = []netip.Addr{netip.MustParseAddr("169.254.169.254")}
	h.r.Resolver.(fakeResolver)["gpu.scuro"] = []netip.Addr{netip.MustParseAddr("127.0.0.1")}
	for _, c := range []struct {
		name, want string
		req        proto.ConnectRequest
	}{
		{"a public name", proto.CodeOK, proto.ConnectRequest{Host: "api.example.com", Port: 443}},
		{"another port of the rule", proto.CodeOK, proto.ConnectRequest{Host: "api.example.com", Port: 22}},
		{"a port that is not listed", proto.CodeDenied, proto.ConnectRequest{Host: "api.example.com", Port: 25}},
		{"DNS", proto.CodeDenied, proto.ConnectRequest{Host: "api.example.com", Port: 53}},
		{"DNS over TLS", proto.CodeDenied, proto.ConnectRequest{Host: "api.example.com", Port: 853}},
		{"a public address", proto.CodeDenied, proto.ConnectRequest{Host: "93.184.216.34", Port: 443}},
		{"a private address", proto.CodeDenied, proto.ConnectRequest{Host: "192.168.1.10", Port: 443}},
		{"loopback", proto.CodeDenied, proto.ConnectRequest{Host: "127.0.0.1", Port: 22}},
		{"a name of a private address", proto.CodeDenied, proto.ConnectRequest{Host: "inside.example.org", Port: 443}},
		{"a name of the metadata service", proto.CodeDenied, proto.ConnectRequest{Host: "meta.example.org", Port: 443}},
		{"a name with one loopback answer", proto.CodeDenied, proto.ConnectRequest{Host: "rebind.example.org", Port: 443}},
		{"this host", proto.CodeDenied, proto.ConnectRequest{Host: policy.HostDomain, Port: 22}},
		{"another VM", proto.CodeDenied, proto.ConnectRequest{VM: "gpu", Port: 443}},
		{"another VM as a host name", proto.CodeDenied, proto.ConnectRequest{Host: "gpu.scuro", Port: 443}},
	} {
		if got := h.do(t, "agent", c.req); got != c.want {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
	}
}

// Full Internet does not send a secret to more sites: its placeholder stays
// a placeholder everywhere but at the hosts named for it.
func TestFullInternetKeepsSecretsAtTheirHosts(t *testing.T) {
	h := newROWith(t, fullPolicy)
	h.r.Secrets = fakeSecrets{vals: map[string]string{"gh": "REAL-GH-TOKEN"}, owner: 1005}
	ph := h.vm.Placeholders()[0]
	req := func(host string) string {
		return fmt.Sprintf("GET / HTTP/1.1\r\nHost: %s\r\nAuthorization: Bearer %s\r\n\r\n", host, ph)
	}
	c, br := h.guestTo(t, "example.com")
	body(send(t, c, br, req("example.com")))
	if got := h.lastReq.Load().Header.Get("Authorization"); got != "Bearer REAL-GH-TOKEN" {
		t.Errorf("the host of the secret got %q", got)
	}
	if needsInspection(h.vm, "other.test", 443) {
		t.Error("the router reads traffic to a host with neither a secret nor a read-only rule")
	}
	// The router passes the bytes for another site on as they are.
	guest, code := h.open(t, "other.test", 443)
	if code != proto.CodeOK {
		t.Fatal(code)
	}
	defer guest.Close()
	if n := len(secretsFor(h.vm.Policy, "other.test")); n != 0 {
		t.Errorf("%d secrets for a host that no secret names", n)
	}
}

// Taking full Internet back closes the connections that were open under it.
func TestFullInternetTakenBackCutsStreams(t *testing.T) {
	for name, to := range map[string]string{
		"read-only": strings.Replace(fullPolicy, `"access":"full"`, `"access":"read_only"`, 1),
		"one port":  strings.Replace(fullPolicy, `[22,443]`, `[22]`, 1),
		"one site":  strings.Replace(fullPolicy, `"host":"*"`, `"host":"example.com"`, 1),
	} {
		h := newROWith(t, fullPolicy)
		c, code := h.open(t, "other.test", 443)
		if code != proto.CodeOK {
			t.Fatal(name, code)
		}
		if n := h.r.Revalidate(); n != 0 {
			t.Errorf("%s: cut %d streams that are allowed", name, n)
		}
		h.vm.SetPolicy(mustPolicy(t, to))
		if n := h.r.Revalidate(); n != 1 {
			t.Errorf("%s: cut %d streams, want 1", name, n)
		}
		if _, err := io.ReadAll(c); err != nil {
			t.Errorf("%s: the guest's end did not close: %v", name, err)
		}
	}
}

// A data limit per destination counts all sites of a "*" rule as one, so a
// new name does not get a new allowance.
func TestFullInternetIsOneDestination(t *testing.T) {
	p := mustPolicy(t, fullPolicy)
	a, b := ruleKey(p, "a.example.com", netip.Addr{}, 443), ruleKey(p, "b.example.org", netip.Addr{}, 22)
	if a != b || a != "host:*" {
		t.Errorf("%q and %q", a, b)
	}
}
