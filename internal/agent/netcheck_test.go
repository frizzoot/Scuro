package agent

import (
	"errors"
	"testing"
	"time"

	"scuro/internal/proto"
)

func probe(ifaces []string, dialErr error) netProbe {
	return netProbe{
		interfaces: func() []string { return ifaces },
		dial:       func(string, time.Duration) error { return dialErr },
	}
}

func TestNetProbe(t *testing.T) {
	fail := errors.New("network is unreachable")
	for _, tc := range []struct {
		name   string
		ifaces []string
		dial   error
		want   string
	}{
		{"nothing leads out", nil, fail, proto.NetIsolated},
		{"an interface with an address", []string{"eth0"}, fail, proto.NetLeak},
		{"a direct connection works", nil, nil, proto.NetLeak},
	} {
		if got := probe(tc.ifaces, tc.dial).run(); got != tc.want {
			t.Errorf("%s: got %q, want %q", tc.name, got, tc.want)
		}
	}
}
