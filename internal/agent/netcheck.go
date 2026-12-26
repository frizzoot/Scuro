package agent

import (
	"net"
	"sync"
	"sync/atomic"
	"time"

	"scuro/internal/proto"
)

// The guest should have no way out except the router, over vsock. This check
// tests that from inside, once, shortly after start: it looks for a network
// interface with an address and tries a direct connection to a public
// address. Either one working means the VM was given a network it should not
// have (a wrong QEMU argument, a kernel with a NIC driver and a DHCP client).
// The result is reported with the health figures, so `scuro ps` shows it.

// netProbeTimeout bounds each direct connection attempt.
const netProbeTimeout = 2 * time.Second

// netProbeTargets are public addresses a direct connect is tried against. An
// isolated guest fails at once ("network is unreachable").
var netProbeTargets = []string{"1.1.1.1:443", "[2606:4700:4700::1111]:443"}

type netProbe struct {
	// interfaces returns the names of up, non-loopback interfaces that have an address.
	interfaces func() []string
	// dial tries one direct connection.
	dial func(addr string, timeout time.Duration) error
}

// run returns proto.NetLeak if anything leads out, proto.NetIsolated if not.
func (p netProbe) run() string {
	if len(p.interfaces()) > 0 {
		return proto.NetLeak
	}
	for _, t := range netProbeTargets {
		if p.dial(t, netProbeTimeout) == nil {
			return proto.NetLeak
		}
	}
	return proto.NetIsolated
}

func systemProbe() netProbe {
	return netProbe{
		interfaces: func() []string {
			var out []string
			ifs, err := net.Interfaces()
			if err != nil {
				return nil
			}
			for _, i := range ifs {
				if i.Flags&net.FlagLoopback != 0 || i.Flags&net.FlagUp == 0 {
					continue
				}
				if addrs, err := i.Addrs(); err == nil && len(addrs) > 0 {
					out = append(out, i.Name)
				}
			}
			return out
		},
		dial: func(addr string, timeout time.Duration) error {
			c, err := net.DialTimeout("tcp", addr, timeout)
			if err == nil {
				c.Close()
			}
			return err
		},
	}
}

var (
	netCheckOnce   sync.Once
	netCheckResult atomic.Value // string
)

// StartNetCheck runs the check in the background, once.
func StartNetCheck() {
	netCheckOnce.Do(func() {
		go func() {
			r := systemProbe().run()
			if r == proto.NetLeak {
				Logf("network check: this guest has a way out that does not go through the router")
			}
			netCheckResult.Store(r)
		}()
	})
}

// NetCheckResult is the check's result, or "" while it is still running.
func NetCheckResult() string {
	s, _ := netCheckResult.Load().(string)
	return s
}
