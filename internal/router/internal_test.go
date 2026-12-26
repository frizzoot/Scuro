package router

import (
	"context"
	"net/netip"
	"strings"
	"testing"

	"scuro/internal/proto"
)

// A private range stays blocked unless the policy has an "internal" cidr
// rule for it, and even then metadata and loopback do not open.
func TestInternalRule(t *testing.T) {
	h := newHarness(t)
	h.vms["agent"].Policy = mustPolicy(t, strings.Replace(agentPolicy, `{"cidr":"8.8.8.0/24","ports":[443],"access":"full"}`,
		`{"cidr":"8.8.8.0/24","ports":[443],"access":"full"},{"cidr":"10.1.2.0/24","ports":[8080],"access":"full","internal":true}`, 1))
	cases := []struct {
		name string
		host string
		port int
		want string
	}{
		{"opened range", "10.1.2.9", 8080, proto.CodeOK},
		{"opened range, other port", "10.1.2.9", 9090, proto.CodeDenied},
		{"outside opened range", "10.1.3.9", 8080, proto.CodeDenied},
		{"private cidr without internal", "192.168.5.9", 8080, proto.CodeDenied},
		{"metadata", "169.254.169.254", 8080, proto.CodeDenied},
		{"loopback", "127.0.0.1", 8080, proto.CodeDenied},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := h.do(t, "agent", proto.ConnectRequest{Host: c.host, Port: c.port}); got != c.want {
				t.Errorf("got %s, want %s", got, c.want)
			}
		})
	}
}

// guardedDial lets a private address through only for the one address connect
// opened in the context.
func TestGuardedDialInternalOnlyWhenOpened(t *testing.T) {
	ap := netip.MustParseAddrPort("10.255.255.1:1")
	if _, err := guardedDial(context.Background(), ap); err == nil || !strings.Contains(err.Error(), "refusing") {
		t.Fatalf("dialed without an opened address: %v", err)
	}
	ctx := context.WithValue(context.Background(), internalKey{}, netip.MustParseAddr("10.255.255.2"))
	if _, err := guardedDial(ctx, ap); err == nil || !strings.Contains(err.Error(), "refusing") {
		t.Fatalf("dialed a different address: %v", err)
	}
}
