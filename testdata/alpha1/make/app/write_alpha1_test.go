package app

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"scuro/internal/chansec"
	"scuro/internal/firewall"
	"scuro/internal/peer"
	"scuro/internal/policy"
)

func TestWriteAlpha1(t *testing.T) {
	out := os.Getenv("SCURO_ALPHA1")
	write := func(name string, data []byte, err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(out, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("etc/firewall.json", firewall.Settings{RouterUID: 990, VMUIDFirst: 64000, VMUIDLast: 64015, Internal: []string{"10.1.2.0/24"}, HostPorts: []int{8123, 11434}}.JSON(), nil)

	if err := os.MkdirAll(filepath.Join(out, "helper"), 0o755); err != nil {
		t.Fatal(err)
	}
	key, err := chansec.LoadOrCreateKey(filepath.Join(out, "helper", "peer.key"), "peer.scuro")
	if err != nil {
		t.Fatal(err)
	}
	other, err := chansec.NewRouterKey("peer.scuro")
	if err != nil {
		t.Fatal(err)
	}
	peers := filepath.Join(out, "helper", "peers")
	if err := peer.PublishIdentity(peers, key.Public); err != nil {
		t.Fatal(err)
	}
	if err := (&peer.Store{Version: 2, Peers: []peer.Peer{
		{Name: "attic", Address: "ssh://user@attic.example", Fingerprint: peer.Fingerprint(other.Public), PairedAt: time.Unix(1798000000, 0).UTC()},
	}}).Save(peers); err != nil {
		t.Fatal(err)
	}

	member := `{"version":1,"name":"api","image":{"min_tier":"native"},"resources":{"vcpus":1,"memory_mib":256},"gpu":{"mode":"none"},
 "network":{"secure_channel":"required","routes":[{"to":"db","port":5432}]}}`
	write("user/projects/lab/api.json", []byte(member), nil)
	project := &policy.Project{Version: 1, Members: []policy.ProjectMember{{Name: "api", File: "api.json"}, {Name: "web"}},
		Routes: []policy.ProjectRoute{{From: "api", To: "db", Port: 5432}, {From: "web", To: "attic/files", Port: 445}}, HostExec: []string{"web"}}
	data, err := ProjectJSON(project)
	write("user/projects/lab/scuro.json", data, err)
}
