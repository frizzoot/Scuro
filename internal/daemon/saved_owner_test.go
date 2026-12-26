package daemon

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"scuro/internal/chansec"
	"scuro/internal/helperipc"
)

// foreignSaved gives a daemon that reconnected the running VM demo of uid
// 1000, but could not replace the saved definition of uid 2000 under the
// same hostname.
func foreignSaved(t *testing.T) (*Daemon, *runtimeHelper, SavedVM) {
	t.Helper()
	d, h, dir := newRuntimeDaemon(t)
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStart, Image: "base", Policy: pol}))
	v, _ := d.VMs.ByName("demo")
	agent, _ := chansec.NewIdentity("agent")
	if err := v.EnrollIdentity(agent.Public, nil); err != nil {
		t.Fatal(err)
	}
	other := strings.Replace(pol, `"network":{}`, `"network":{"egress":[{"host":"private.example","ports":[443],"access":"full"}]}`, 1)
	if err := d.saved().Put(SavedVM{Name: "demo", Image: "base", Owner: 2000, Policy: other}); err != nil {
		t.Fatal(err)
	}
	next := replacementDaemon(t, d, h, dir)
	// The save of the reconnected VM fails: its directory cannot be used.
	next.Saved.dir = dir + "/missing"
	if err := next.RestoreRunning(); err != nil {
		t.Fatal(err)
	}
	next.Saved.dir = dir
	live, ok := next.VMs.ByName("demo")
	sv, saved := next.saved().Get("demo")
	if !ok || !saved || live.Owner != 1000 || sv.Owner != 2000 || sv.Policy != other {
		t.Fatalf("setup: live %+v, saved %+v", live, sv)
	}
	return next, h, sv
}

// A running VM's policy row never carries the saved definition of another
// owner, or says that one differs. Root sees the running VM the same way.
func TestPoliciesOmitAnotherOwnersSavedPolicy(t *testing.T) {
	d, _, sv := foreignSaved(t)
	for _, uid := range []int{1000, 0} {
		for _, name := range []string{"", "demo"} {
			r := must(t, d.DoAs(uid, helperipc.Request{Op: helperipc.OpPolicies, Name: name}))
			if len(r.Policies) != 1 {
				t.Fatalf("uid %d: rows %+v", uid, r.Policies)
			}
			row := r.Policies[0]
			if !row.Running || row.SavedDiffers || row.SavedText != "" || row.SavedBase != "" {
				t.Fatalf("uid %d: row %+v", uid, row)
			}
			if b, _ := json.Marshal(r); strings.Contains(string(b), "private.example") {
				t.Fatalf("uid %d: the reply holds the saved policy: %s", uid, b)
			}
		}
	}
	// The base is no way to test guesses of the saved policy either.
	base := must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpPolicies, Name: "demo"})).Policies[0].Base
	sv.Policy = pol
	if err := d.saved().Put(sv); err != nil {
		t.Fatal(err)
	}
	if got := must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpPolicies, Name: "demo"})).Policies[0].Base; got != base {
		t.Fatal("the base depends on another owner's saved policy")
	}
}

// An apply to a running VM neither shows nor changes the saved definition of
// another owner, with or without a saved copy.
func TestApplyLeavesAnotherOwnersSavedPolicy(t *testing.T) {
	d, _, sv := foreignSaved(t)
	next := strings.Replace(pol, `"network":{}`, `"network":{"host_exec":true}`, 1)
	for _, uid := range []int{1000, 0} {
		r := must(t, d.DoAs(uid, helperipc.Request{Op: helperipc.OpApply, Policy: next, DryRun: true}))
		if r.Apply == nil || len(r.Apply.Changes) == 0 || r.Apply.SavedDiffers || len(r.Apply.SavedChanges) != 0 {
			t.Fatalf("uid %d: preview %+v", uid, r.Apply)
		}
		// Even with the right base, a saved copy is refused.
		refused(t, "a saved copy for another owner's definition", d.DoAs(uid, helperipc.Request{Op: helperipc.OpApply, Policy: next, SavedPolicy: next, SavedBase: savedBase(sv)}))
	}
	if v, _ := d.VMs.ByName("demo"); v.Pol().Network.HostExec {
		t.Fatal("a refused apply changed the rules in force")
	}
	r := must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpApply, Policy: next}))
	if r.Apply == nil || !r.Apply.SaveFailed || !strings.Contains(r.Log, "belongs to another user") {
		t.Fatalf("apply %+v, log %q", r.Apply, r.Log)
	}
	if v, _ := d.VMs.ByName("demo"); !v.Pol().Network.HostExec {
		t.Fatal("the live rules did not change")
	}
	if got, _ := d.saved().Get("demo"); !reflect.DeepEqual(got, sv) {
		t.Fatalf("the saved definition changed: %+v", got)
	}
}

// A VM that just exited can still be registered. Its owner cannot remove
// another owner's saved definition in that time.
func TestRemoveNeedsTheSavedOwner(t *testing.T) {
	d, h, _ := foreignSaved(t)
	h.life.exit("demo")
	refused(t, "removing another owner's definition", d.DoAs(1000, helperipc.Request{Op: helperipc.OpRemove, Name: "demo"}))
	if _, ok := d.saved().Get("demo"); !ok {
		t.Fatal("the saved definition was removed")
	}
}
