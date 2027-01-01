package app

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"scuro/internal/chansec"
	"scuro/internal/firewall"
	"scuro/internal/limits"
	"scuro/internal/olddata"
	"scuro/internal/peer"
	"scuro/internal/policy"
	"scuro/internal/strictjson"
)

func TestReadOldFirewall(t *testing.T) {
	olddata.Each(t, func(t *testing.T, old olddata.Release) {
		got, err := firewall.LoadSettings(filepath.Join(old.Dir(t, "etc"), "firewall.json"))
		want := &firewall.Settings{RouterUID: 990, VMUIDFirst: 64000, VMUIDLast: 64015, Internal: []string{"10.1.2.0/24"}, HostPorts: []int{8123, 11434}}
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("the settings are %+v (%v)", got, err)
		}
	})
}

// Other hosts pin the peer key, so it must stay the same.
func TestReadOldPeers(t *testing.T) {
	olddata.Each(t, func(t *testing.T, old olddata.Release) {
		dir := old.Dir(t, "helper")
		s, err := peer.LoadStore(filepath.Join(dir, "peers"))
		if err != nil || len(s.Peers) != 1 || s.Peers[0].Name != "attic" || s.Peers[0].Address != "ssh://user@attic.example" || s.Peers[0].PairedAt.Unix() != 1798000000 {
			t.Errorf("the peers are %+v (%v)", s, err)
		}
		key, err := chansec.LoadOrCreateKey(filepath.Join(dir, "peer.key"), "peer.scuro")
		if err != nil {
			t.Fatal(err)
		}
		again := t.TempDir()
		if err := peer.PublishIdentity(again, key.Public); err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile(filepath.Join(again, peer.PublicIdentityFile))
		if err != nil || !bytes.Equal(got, old.File(t, "helper/peers/"+peer.PublicIdentityFile)) {
			t.Error("the peer key has another public half")
		}
	})
}

func TestReadOldProject(t *testing.T) {
	olddata.Each(t, func(t *testing.T, old olddata.Release) {
		got, err := policy.ParseProject(old.File(t, "user/projects/lab/scuro.json"))
		want := &policy.Project{Version: 1, Members: []policy.ProjectMember{{Name: "api", File: "api.json"}, {Name: "web"}},
			Routes: []policy.ProjectRoute{{From: "api", To: "db", Port: 5432}, {From: "web", To: "attic/files", Port: 445}}, HostExec: []string{"web"}}
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("the project is %+v (%v)", got, err)
		}
		root, p, err := OpenProjectFile(filepath.Join(old.Dir(t, "user/projects/lab"), policy.ProjectFile))
		if err != nil {
			t.Fatal(err)
		}
		defer root.Close()
		if end, _, err := ProjectPolicy(root, p.Members[0].File); err != nil || end.VM != "api" {
			t.Errorf("the member is %+v (%v)", end, err)
		}
	})
}

// The settings of a newer version of Scuro are not read in part.
func TestSettingsOfNewerVersion(t *testing.T) {
	for name, c := range map[string]struct {
		file string
		drop []string
		read func(path string) error
	}{
		"firewall": {"etc/firewall.json", nil, func(p string) error { _, err := firewall.LoadSettings(p); return err }},
		"limits":   {"etc/limits.json", nil, func(p string) error { _, err := limits.Load(p, false); return err }},
		"peers":    {"helper/peers/peers.json", []string{"version"}, func(p string) error { _, err := peer.LoadStore(filepath.Dir(p)); return err }},
	} {
		t.Run(name, func(t *testing.T) {
			for _, change := range []string{`"future_field":true`, `"version":9`, `"version":9,"peers":"a"`} {
				var drop []string
				if strings.Contains(change, "version") {
					if c.drop == nil {
						continue
					}
					drop = c.drop
				}
				if strings.Contains(change, "peers") {
					drop = append(slices.Clone(drop), "peers")
				}
				path := filepath.Join(olddata.Alpha4.Dir(t, filepath.Dir(c.file)), filepath.Base(c.file))
				unchanged := olddata.Later(t, path, change, drop...)
				if err := c.read(path); !strictjson.IsNewer(err) {
					t.Errorf("%s: %v", change, err)
				}
				unchanged()
			}
		})
	}
}
