package netrules

import (
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestAddrDenied(t *testing.T) {
	deny := []string{"127.0.0.1", "10.1.2.3", "169.254.169.254", "192.168.1.1", "100.64.0.1",
		"::1", "::ffff:127.0.0.1", "::ffff:10.0.0.1", "fe80::1", "fd00:ec2::254", "64:ff9b::7f00:1",
		"2002:7f00:1::1", "ff02::1", "255.255.255.255", "0.0.0.0", "::",
		"::7f00:1", "::a00:1", "::ffff:0:7f00:1"}
	allow := []string{"8.8.8.8", "1.1.1.1", "2606:4700:4700::1111", "::ffff:8.8.8.8"}
	for _, s := range deny {
		if !AddrDenied(netip.MustParseAddr(s)) {
			t.Errorf("%s allowed", s)
		}
	}
	for _, s := range allow {
		if AddrDenied(netip.MustParseAddr(s)) {
			t.Errorf("%s denied", s)
		}
	}
	if !AddrDenied(netip.Addr{}) || !AddrDenied(netip.MustParseAddr("2606:4700::1%eth0")) {
		t.Error("invalid or zoned address allowed")
	}
}

func TestHostDiscoveryFailureBlocksDials(t *testing.T) {
	fakeHost(t, "93.184.216.5/24")
	if !AddrDenied(netip.MustParseAddr("93.184.216.10")) {
		t.Fatal("host subnet not loaded")
	}
	hostSource = func() ([]net.Addr, error) { return nil, errors.New("interface discovery failed") }
	hostAt = time.Time{}
	if !AddrDenied(netip.MustParseAddr("8.8.8.8")) || Exceptable(netip.MustParseAddr("10.1.2.3")) {
		t.Fatal("unknown host networks authorized a dial")
	}
	if IsLocal(netip.MustParseAddr("93.184.216.5")) || IsLocal(netip.MustParseAddr("8.8.8.8")) {
		t.Fatal("unknown address accepted as a host service")
	}
	if got := HostNetworks(); len(got) != 1 || got[0].String() != "93.184.216.0/24" {
		t.Fatalf("last good snapshot lost: %v", got)
	}
	hostSource = func() ([]net.Addr, error) { return nil, nil }
	hostAt = time.Time{}
	if AddrDenied(netip.MustParseAddr("8.8.8.8")) {
		t.Fatal("routing did not recover after a successful refresh")
	}
}

func TestFailedDiscoveryIsRetriedSoon(t *testing.T) {
	fakeHost(t, "192.168.1.20/24")
	good, calls := hostSource, 0
	hostSource = func() ([]net.Addr, error) {
		if calls++; calls == 1 {
			return nil, errors.New("interface discovery failed")
		}
		return good()
	}
	out := netip.MustParseAddr("8.8.8.8")
	if !AddrDenied(out) || !AddrDenied(out) || calls != 1 {
		t.Fatalf("a failed read must close outside traffic and not be repeated for every address (%d reads)", calls)
	}
	hostAt = time.Now().Add(-hostRetry)
	if AddrDenied(out) || calls != 2 {
		t.Fatalf("not retried after %v (%d reads)", hostRetry, calls)
	}
	hostAt = time.Now().Add(-hostRetry)
	if AddrDenied(out) || calls != 2 {
		t.Fatalf("a good read must last longer than %v (%d reads)", hostRetry, calls)
	}
}

// The list expires between any two checks here, and every second read fails.
func TestOwnAddressStaysClosedWhileTheListChanges(t *testing.T) {
	fakeHost(t, "192.168.1.20/24")
	good, calls, ttl, retry := hostSource, 0, hostTTL, hostRetry
	hostSource = func() ([]net.Addr, error) {
		if calls++; calls%2 == 0 {
			return nil, errors.New("interface discovery failed")
		}
		return good()
	}
	hostTTL, hostRetry = 0, 0
	t.Cleanup(func() { hostTTL, hostRetry = ttl, retry })
	for range 10 {
		if Exceptable(netip.MustParseAddr("192.168.1.20")) {
			t.Fatal("this host's own address opened by a failed read")
		}
	}
}

func TestMaskThatIsNoPrefixClosesOnlyItsAddress(t *testing.T) {
	fakeHost(t)
	own := net.IPv4(203, 1, 113, 5)
	hostSource = func() ([]net.Addr, error) {
		return []net.Addr{
			&net.IPNet{IP: own, Mask: net.IPv4Mask(255, 0, 255, 0)},
			&net.IPNet{IP: net.ParseIP("2606:4700:1234::5"), Mask: nil},
			&net.IPNet{IP: net.IPv4(93, 184, 216, 5), Mask: net.CIDRMask(120, 128)},
		}, nil
	}
	for s, want := range map[string]bool{
		"8.8.8.8": false, "2606:4700:4700::1111": false, "203.1.113.6": false,
		"203.1.113.5": true, "2606:4700:1234::5": true, "93.184.216.77": true, "93.184.217.1": false,
	} {
		if got := AddrDenied(netip.MustParseAddr(s)); got != want {
			t.Errorf("AddrDenied(%s) = %v", s, got)
		}
	}
	if !IsLocal(netip.MustParseAddr("203.1.113.5")) {
		t.Error("the address itself is still this host's own")
	}
}

func TestAzureAndMetadataDenied(t *testing.T) {
	for _, s := range []string{"168.63.129.16", "169.254.169.254", "100.100.100.200", "fd00:ec2::254"} {
		if !AddrDenied(netip.MustParseAddr(s)) {
			t.Errorf("%s allowed", s)
		}
	}
}

func TestInternalExceptions(t *testing.T) {
	ok := []string{"10.1.2.0/24", "192.168.0.0/16", "172.16.5.4/32", "fd12:3456::/32", "100.64.0.0/11"}
	no := []string{"8.8.8.0/24", "127.0.0.0/8", "169.254.0.0/16", "10.0.0.0/7", "100.64.0.0/10", "fc00::/6", "fd00:ec2::/32", "100.100.100.0/24", "0.0.0.0/0"}
	for _, s := range ok {
		if !PrefixInternal(netip.MustParsePrefix(s)) {
			t.Errorf("%s not openable", s)
		}
	}
	for _, s := range no {
		if PrefixInternal(netip.MustParsePrefix(s)) {
			t.Errorf("%s openable", s)
		}
	}
	if !Exceptable(netip.MustParseAddr("192.168.1.9")) || Exceptable(netip.MustParseAddr("100.100.100.200")) || Exceptable(netip.MustParseAddr("8.8.8.8")) {
		t.Error("Exceptable wrong")
	}
}

func fakeHost(t *testing.T, addrs ...string) {
	t.Helper()
	old, oldAt := hostSource, hostAt
	hostSource = func() ([]net.Addr, error) {
		var out []net.Addr
		for _, s := range addrs {
			p := netip.MustParsePrefix(s)
			out = append(out, &net.IPNet{IP: p.Addr().AsSlice(), Mask: net.CIDRMask(p.Bits(), p.Addr().BitLen())})
		}
		return out, nil
	}
	hostMu.Lock()
	hostAt = time.Time{}
	hostMu.Unlock()
	t.Cleanup(func() {
		hostSource = old
		hostMu.Lock()
		hostAt = oldAt
		hostMu.Unlock()
		hostAt = time.Time{}
	})
}

func TestHostNetworksDenied(t *testing.T) {
	fakeHost(t, "93.184.216.5/24", "2606:4700:1234::5/64", "192.168.1.20/24")
	for _, s := range []string{"93.184.216.1", "93.184.216.200", "2606:4700:1234::99"} {
		if !AddrDenied(netip.MustParseAddr(s)) {
			t.Errorf("%s in a host network but allowed", s)
		}
	}
	if AddrDenied(netip.MustParseAddr("93.184.217.1")) {
		t.Error("neighbouring network denied")
	}
	// The host's own address is never exceptable, the rest of its LAN is.
	if Exceptable(netip.MustParseAddr("192.168.1.20")) || !Exceptable(netip.MustParseAddr("192.168.1.21")) {
		t.Error("host address exceptions wrong")
	}
}
