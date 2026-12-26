package daemon

import (
	"strings"
	"testing"
	"time"

	"scuro/internal/helperipc"
)

// A restart may reject the concurrent apply or refuse to boot a stale
// revision. Two successes must preserve the confirmed narrower policy.
func TestAlphaReviewRestartKeepsAcceptedApply(t *testing.T) {
	d, h := newLife(t)
	wider := strings.Replace(pol, `"network":{}`, `"network":{"egress":[{"host":"example.org","ports":[443],"access":"full"}]}`, 1)
	start := must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStart, Policy: wider, Image: "base"}))
	preview := must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpApply, Policy: pol, DryRun: true}))
	asked := make(chan struct{})
	d.Shutdown = func(name string) error { close(asked); return nil }
	finished := make(chan helperipc.Response, 1)
	go func() {
		finished <- d.DoAs(1000, helperipc.Request{Op: helperipc.OpRestart, Name: "demo", ExpectedInstance: start.VMs[0].Instance})
	}()
	select {
	case <-asked:
	case <-time.After(3 * time.Second):
		t.Fatal("restart never requested shutdown")
	}
	applied := make(chan helperipc.Response, 1)
	go func() {
		applied <- d.DoAs(1000, helperipc.Request{Op: helperipc.OpApply, Policy: pol, ApplyBase: preview.Apply.Base})
	}()
	var res helperipc.Response
	select {
	case res = <-applied:
		h.exit("demo")
	case <-time.After(time.Second): // Serializing the apply until shutdown completes is also safe.
		h.exit("demo")
		res = <-applied
	}
	restarted := <-finished
	if res.Error != "" || restarted.Error != "" {
		return
	}
	if res.Apply == nil || res.Apply.SaveFailed {
		t.Fatal("apply did not confirm the save")
	}
	v, ok := d.VMs.ByName("demo")
	sv, saved := d.saved().Get("demo")
	if !ok || !saved || len(v.Pol().Network.Egress) > 0 || strings.Contains(sv.Policy, "example.org") {
		t.Fatal("restart and apply succeeded but the removed egress grant returned")
	}
}

// A restart starts the definition as it is once the stop ends: a change
// saved while the guest shut down is kept, and a definition replaced under
// the name is never started in its place.
func TestRestartStartsTheCurrentDefinition(t *testing.T) {
	wider := strings.Replace(pol, `"network":{}`, `"network":{"egress":[{"host":"example.org","ports":[443],"access":"full"}]}`, 1)
	for _, replaced := range []bool{false, true} {
		d, h := newLife(t)
		start := must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStart, Policy: wider, Image: "base"}))
		d.Shutdown = func(name string) error {
			sv, _ := d.saved().Get(name)
			sv.Policy = pol
			if replaced {
				// Removed and created again: a new definition.
				if err := d.saved().Delete(name); err != nil {
					t.Error(err)
				}
				sv.Definition = ""
			}
			if err := d.saved().Put(sv); err != nil {
				t.Error(err)
			}
			go h.exit(name)
			return nil
		}
		r := d.DoAs(1000, helperipc.Request{Op: helperipc.OpRestart, Name: "demo", ExpectedInstance: start.VMs[0].Instance})
		v, running := d.VMs.ByName("demo")
		if replaced {
			if r.Error == "" || running {
				t.Fatalf("replaced definition: restart %q, running %v", r.Error, running)
			}
			continue
		}
		if r.Error != "" || !running || len(v.Pol().Network.Egress) != 0 {
			t.Fatalf("restart %q, running %v: the change saved during the stop was not kept", r.Error, running)
		}
	}
}

// An apply while a stop or restart is in progress is refused, so the
// restart cannot undo it.
func TestApplyWaitsForAStop(t *testing.T) {
	d, h := newLife(t)
	wider := strings.Replace(pol, `"network":{}`, `"network":{"egress":[{"host":"example.org","ports":[443],"access":"full"}]}`, 1)
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStart, Policy: wider, Image: "base"}))
	asked := make(chan struct{})
	d.Shutdown = func(string) error { close(asked); return nil }
	stopped := make(chan helperipc.Response, 1)
	go func() { stopped <- d.DoAs(1000, helperipc.Request{Op: helperipc.OpStop, Name: "demo"}) }()
	<-asked
	applied := make(chan helperipc.Response, 1)
	go func() { applied <- d.DoAs(1000, helperipc.Request{Op: helperipc.OpApply, Policy: pol}) }()
	select {
	case r := <-applied:
		if !strings.Contains(r.Error, "stop or restart in progress") {
			t.Errorf("apply during the stop: %+v", r)
		}
		h.exit("demo")
	case <-time.After(time.Second):
		// Waiting for the stop is safe too: the apply then changes the
		// saved definition, which a restart reads after its stop.
		h.exit("demo")
		<-applied
	}
	must(t, <-stopped)
}

// An apply to a running VM may carry its saved copy with the same change.
// It is saved in place of the rules in force, only while the saved policy
// is the one it was made from, and only when it changes network rules.
func TestApplyWithSavedCopy(t *testing.T) {
	d, _ := newLife(t)
	live := strings.Replace(pol, `"network":{}`, `"network":{"host_exec":true}`, 1)
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStart, Policy: live, Image: "base"}))
	sv, _ := d.saved().Get("demo")
	sv.Policy = strings.Replace(pol, `"network":{}`, `"network":{"routes":[{"to":"api","port":8080}]}`, 1)
	if err := d.saved().Put(sv); err != nil {
		t.Fatal(err)
	}
	rows := must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpPolicies, Name: "demo"})).Policies
	if len(rows) != 1 || !rows[0].SavedDiffers || rows[0].SavedText != sv.Policy || rows[0].SavedBase == "" {
		t.Fatalf("policy row %+v", rows)
	}
	row := rows[0]
	wider := strings.Replace(pol, `"memory_mib":64`, `"memory_mib":128`, 1)
	refused(t, "a saved copy that changes resources", d.DoAs(1000, helperipc.Request{Op: helperipc.OpApply, Policy: row.Text, ApplyBase: row.Base, SavedPolicy: wider, SavedBase: row.SavedBase}))
	refused(t, "a saved copy without its base", d.DoAs(1000, helperipc.Request{Op: helperipc.OpApply, Policy: row.Text, ApplyBase: row.Base, SavedPolicy: pol}))
	refused(t, "a saved copy on another op", d.DoAs(1000, helperipc.Request{Op: helperipc.OpStop, Name: "demo", SavedPolicy: pol}))
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpApply, Policy: row.Text, ApplyBase: row.Base, SavedPolicy: pol, SavedBase: row.SavedBase}))
	if got, _ := d.saved().Get("demo"); got.Policy != pol {
		t.Fatalf("saved %s, want the saved copy", got.Policy)
	}
	if v, _ := d.VMs.ByName("demo"); !v.Pol().Network.HostExec {
		t.Fatal("the rules in force changed")
	}
	refused(t, "a stale saved base", d.DoAs(1000, helperipc.Request{Op: helperipc.OpApply, Policy: row.Text, ApplyBase: row.Base, SavedPolicy: pol, SavedBase: row.SavedBase}))
}

// Every policy read carries the generation of the caller's policy state:
// the same until a policy, a boot or a saved definition changes.
func TestPolicyReadsCarryAGeneration(t *testing.T) {
	d, _ := newLife(t)
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStart, Policy: pol, Image: "base"}))
	gen := func() string {
		t.Helper()
		g := must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpPolicies, Name: "demo"})).PolicyGeneration
		if g == "" {
			t.Fatal("no generation")
		}
		return g
	}
	first := gen()
	if gen() != first {
		t.Fatal("the generation changed without a change")
	}
	if all := must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpPolicies})).PolicyGeneration; all != first {
		t.Fatal("a read of every VM has another generation")
	}
	wider := strings.Replace(pol, `"network":{}`, `"network":{"host_exec":true}`, 1)
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpApply, Policy: wider}))
	if gen() == first {
		t.Fatal("the generation stayed after an apply")
	}
}
