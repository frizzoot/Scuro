package policy

import (
	"strings"
	"testing"
)

func remoteDoc(network string) []byte {
	return []byte(`{"version":1,"name":"demo","image":{"min_tier":"native"},
 "resources":{"vcpus":1,"memory_mib":64},"gpu":{"mode":"none"},"network":` + network + `}`)
}

func TestRemoteRoutes(t *testing.T) {
	p, err := Parse(remoteDoc(`{"remote":[{"peer":"lab","vm":"web","port":80}],"listen":[{"port":80,"from":["lab/app","local"]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Network.Remote) != 1 || p.Network.Remote[0].Peer != "lab" {
		t.Fatalf("remote not read: %+v", p.Network.Remote)
	}
}

func TestRemoteRejects(t *testing.T) {
	for name, tc := range map[string]struct{ network, want string }{
		"bad peer":       {`{"remote":[{"peer":"Lab","vm":"web","port":80}]}`, "network.remote[0].peer"},
		"bad vm":         {`{"remote":[{"peer":"lab","vm":"host","port":80}]}`, "network.remote[0].vm"},
		"bad port":       {`{"remote":[{"peer":"lab","vm":"web","port":0}]}`, "network.remote[0].port"},
		"duplicate":      {`{"remote":[{"peer":"lab","vm":"web","port":80},{"peer":"lab","vm":"web","port":80}]}`, "duplicate remote route"},
		"unknown field":  {`{"remote":[{"peer":"lab","vm":"web","port":80,"x":1}]}`, "unknown field"},
		"bad from":       {`{"listen":[{"port":80,"from":["lab/"]}]}`, "PEER/NAME"},
		"from with dots": {`{"listen":[{"port":80,"from":["a.b/app"]}]}`, "PEER/NAME"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Parse(remoteDoc(tc.network))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want one containing %q", err, tc.want)
			}
		})
	}
}

func TestSplitRemoteName(t *testing.T) {
	if vm, peer, ok := SplitRemoteName("web.lab"); !ok || vm != "web" || peer != "lab" {
		t.Fatalf("got %q %q %v", vm, peer, ok)
	}
	for _, bad := range []string{"web", "web.lab.x", ".lab", "web.", "Web.lab"} {
		if _, _, ok := SplitRemoteName(bad); ok {
			t.Errorf("%q accepted", bad)
		}
	}
}
