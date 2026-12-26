package daemon

import (
	"reflect"
	"strings"
	"testing"

	"scuro/internal/helperipc"
	"scuro/internal/policy"
)

func TestPeerTrustOperationsAreNotRelayed(t *testing.T) {
	d, h := newD()
	for _, uid := range []int{0, 1000, 2000} {
		for _, op := range []string{"peer-add", "peer-remove", "peer-set-address"} {
			if r := d.DoAs(uid, helperipc.Request{Op: op, Name: "lab"}); r.Error == "" {
				t.Fatalf("accepted %s for %d", op, uid)
			}
		}
	}
	if strings.HasPrefix(h.last.Op, "peer-") {
		t.Fatal("trust mutation relayed to helper")
	}
}

func TestPeerRefreshOnlyReloadsRootStore(t *testing.T) {
	d, _ := newD()
	called := 0
	d.PeerRefresh = func() error { called++; return nil }
	if r := d.DoAs(1000, helperipc.Request{Op: helperipc.OpPeerRefresh, Name: "lab"}); r.Error == "" {
		t.Fatal("refresh accepted trust input")
	}
	if r := d.DoAs(1000, helperipc.Request{Op: helperipc.OpPeerRefresh}); r.Error != "" || called != 1 {
		t.Fatalf("refresh: %+v (%d)", r, called)
	}
}

func TestRemotePolicyVisibilityAndRecovery(t *testing.T) {
	d, h, dir := newRuntimeDaemon(t)
	wide := strings.Replace(pol, `"network":{}`, `"network":{"host_exec":true,"remote":[{"peer":"lab","vm":"web","port":80},{"peer":"lab","vm":"db","port":5432}]}`, 1)
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStart, Image: "base", Policy: wide}))
	narrow := strings.Replace(wide, `,{"peer":"lab","vm":"db","port":5432}`, "", 1)
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpApply, Policy: narrow}))
	p, err := policy.Parse([]byte(narrow))
	if err != nil {
		t.Fatal(err)
	}
	n := describeNet(p, true, "owner")
	if len(n.Remote) != 1 || n.Remote[0].Peer != "lab" || n.Remote[0].VM != "web" {
		t.Fatalf("remote permission hidden: %+v", n)
	}
	if !ruleSet(&p.Network)["remote route to web.lab:80"] {
		t.Fatal("remote rule missing from change summary")
	}
	if detail := must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpInfo, Name: "demo"})).Info; detail == nil || !detail.HostExec {
		t.Fatal("host command permission hidden from owner diagnostics")
	}
	next := replacementDaemon(t, d, h, dir)
	next.ReconcileControls()
	if err := next.RestoreRunning(); err != nil {
		t.Fatal(err)
	}
	v, ok := next.VMs.ByName("demo")
	if !ok || v.Owner != 1000 || !v.Pol().Network.HostExec || !reflect.DeepEqual(v.Pol().Network.Remote, p.Network.Remote) {
		t.Fatal("recovery lost remote policy or restored revoked route")
	}
	if got := next.network(2000); len(got) != 0 {
		t.Fatal("remote policy exposed to another owner")
	}
}
