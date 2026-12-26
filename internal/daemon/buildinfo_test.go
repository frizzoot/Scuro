package daemon

import (
	"testing"
	"time"

	"scuro/internal/buildinfo"
	"scuro/internal/helperipc"
)

type buildHelper func(helperipc.Request) (*helperipc.Response, error)

func (f buildHelper) Do(r helperipc.Request) (*helperipc.Response, error) { return f(r) }

func TestBuildInfoReadOnlyContract(t *testing.T) {
	d, _ := newD()
	i := buildinfo.Current()
	d.Helper = buildHelper(func(r helperipc.Request) (*helperipc.Response, error) {
		if r.Op != helperipc.OpBuildInfo || r.Name != "" || r.Owner != 0 {
			t.Fatalf("forwarded caller-controlled fields: %+v", r)
		}
		return &helperipc.Response{Build: &i}, nil
	})
	r := d.DoAs(1000, helperipc.Request{Op: helperipc.OpBuildInfo})
	if r.Error != "" || len(r.Builds) != 2 || r.Builds[0].Running.Validate() != nil || r.Builds[1].Running.Validate() != nil {
		t.Fatalf("identity reply: %+v", r)
	}
	for _, req := range []helperipc.Request{{Op: helperipc.OpBuildInfo, Name: "other"}, {Op: helperipc.OpBuildInfo, Owner: 1001}, {Op: helperipc.OpBuildInfo, Policy: "private"}} {
		if d.DoAs(1000, req).Error == "" {
			t.Fatal("accepted extraneous diagnostic fields")
		}
	}
}

func TestAgentIdentityOwnership(t *testing.T) {
	owner, other := 1000, 1001
	for _, test := range []struct {
		uid      int
		noOwners bool
		visible  int
	}{{owner, false, 1}, {0, false, 3}, {other, false, 1}, {owner, true, 3}} {
		d, _ := newD()
		d.NoOwners = test.noOwners
		rows := []helperipc.VMInfo{{Name: "alice", CID: 1001, OwnerUID: &owner, Started: time.Now().Unix()}, {Name: "bob", CID: 1002, OwnerUID: &other, Started: time.Now().Unix()}, {Name: "unknown", CID: 1003, Started: time.Now().Unix()}}
		d.Helper = buildHelper(func(helperipc.Request) (*helperipc.Response, error) {
			return &helperipc.Response{VMs: append([]helperipc.VMInfo(nil), rows...)}, nil
		})
		i := buildinfo.Current()
		shared := &helperipc.VMStats{MemTotalMiB: 256, AgentBuild: &i}
		d.Stats = func(string) (*helperipc.VMStats, error) { return shared, nil }
		r := d.DoAs(test.uid, helperipc.Request{Op: helperipc.OpList})
		visible := 0
		for _, v := range r.VMs {
			if v.Stats == nil || v.Stats.MemTotalMiB != 256 {
				t.Fatal("health counters lost")
			}
			if v.Stats.AgentBuild != nil {
				visible++
			}
		}
		if visible != test.visible {
			t.Fatalf("uid=%d noOwners=%v exposed %d agent identities", test.uid, test.noOwners, visible)
		}
		if shared.AgentBuild == nil {
			t.Fatal("redaction mutated shared stats")
		}
	}
}
