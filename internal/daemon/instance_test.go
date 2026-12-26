package daemon

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"scuro/internal/chansec"
	"scuro/internal/helperipc"
	"scuro/internal/router"
)

func TestRecoveredInstanceSurvivesCleanStopAndScopedRemoval(t *testing.T) {
	d, h, dir := newRuntimeDaemon(t)
	first := must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStart, Policy: pol, Image: "base"})).VMs[0]
	v, _ := d.VMs.ByName("demo")
	agent, err := chansec.NewIdentity("agent")
	if err != nil {
		t.Fatal(err)
	}
	if err := v.EnrollIdentity(agent.Public, nil); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		// Recovery must use the helper's proven live identity, not a stale
		// saved identity or an omitted field in its replacement record.
		sv, _ := d.saved().Get("demo")
		sv.Instance = "stale"
		if err := d.saved().Put(sv); err != nil {
			t.Fatal(err)
		}
		d = replacementDaemon(t, d, h, dir)
		if err := d.RestoreRunning(); err != nil {
			t.Fatal(err)
		}
		sv, _ = d.saved().Get("demo")
		if sv.Instance != first.Instance {
			t.Fatal("recovery lost the live instance in the saved definition")
		}
	}
	d.ShutdownInstance = func(name, expected string) error {
		if name != "demo" || expected != first.Instance {
			t.Fatal("shutdown selected a different instance")
		}
		h.life.exit(name)
		return nil
	}
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStop, Name: "demo", ExpectedInstance: first.Instance}))
	if h.life.did("stop demo") {
		t.Fatal("clean shutdown forced power off")
	}
	// Reopen the on-disk saved store with the VM already stopped.
	d = replacementDaemon(t, d, h, dir)
	refused(t, "stale identity", d.DoAs(1000, helperipc.Request{Op: helperipc.OpRemove, Name: "demo", ExpectedInstance: "stale"}))
	refused(t, "different owner", d.DoAs(2000, helperipc.Request{Op: helperipc.OpRemove, Name: "demo", ExpectedInstance: first.Instance}))
	if _, ok := d.saved().Get("demo"); !ok {
		t.Fatal("refusal removed the saved definition")
	}
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpRemove, Name: "demo", ExpectedInstance: first.Instance}))
}

func TestScopedStopAndRemoveKeepTheirOriginalInstance(t *testing.T) {
	d, h := newLife(t)
	dir := t.TempDir()
	var err error
	d.Saved, err = OpenSaved(dir, d.Log)
	if err != nil {
		t.Fatal(err)
	}
	first := must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStart, Policy: pol, Image: "base"})).VMs[0]
	d.ShutdownInstance = func(name, expected string) error {
		if expected != first.Instance {
			t.Fatal("shutdown lost its instance")
		}
		h.exit(name)
		return nil
	}
	refused(t, "another owner", d.DoAs(2000, helperipc.Request{Op: helperipc.OpStop, Name: "demo", ExpectedInstance: first.Instance}))
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStop, Name: "demo", ExpectedInstance: first.Instance}))
	if h.did("stop demo") {
		t.Fatal("scoped stop forced the VM off")
	}
	// The last instance survives saved-store persistence and clean shutdown.
	d.Saved, err = OpenSaved(dir, d.Log)
	if err != nil {
		t.Fatal(err)
	}
	sv, _ := d.saved().Get("demo")
	if sv.Instance != first.Instance {
		t.Fatal("lost stopped definition identity")
	}
	second := must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStartSaved, Name: "demo"})).VMs[0]
	if second.Instance == first.Instance {
		t.Fatal("reboot reused an instance")
	}
	d.ShutdownInstance = func(string, string) error { t.Fatal("stale session requested shutdown"); return nil }
	refused(t, "stale stop", d.DoAs(1000, helperipc.Request{Op: helperipc.OpStop, Name: "demo", ExpectedInstance: first.Instance}))
	h.exit("demo")
	refused(t, "stale removal", d.DoAs(1000, helperipc.Request{Op: helperipc.OpRemove, Name: "demo", ExpectedInstance: first.Instance}))
	if _, ok := d.saved().Get("demo"); !ok {
		t.Fatal("replacement definition was removed")
	}
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpRemove, Name: "demo", ExpectedInstance: second.Instance}))
}

func TestScopedStopDoesNotForceOnFailureOrRemoveAReplacement(t *testing.T) {
	for _, replace := range []bool{false, true} {
		t.Run(map[bool]string{false: "no-agent-reply", true: "replacement-during-stop"}[replace], func(t *testing.T) {
			d, h := newLife(t)
			first := must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStart, Policy: pol, Image: "base"})).VMs[0]
			d.ShutdownInstance = func(name, expected string) error {
				if !replace {
					return errors.New("no reply")
				}
				h.mu.Lock()
				v := h.vms[name]
				v.Instance = "replacement"
				h.vms[name] = v
				h.mu.Unlock()
				old, _ := d.VMs.ByName(name)
				d.VMs.Add(&router.VM{Name: name, Instance: "replacement", Owner: 1000, Policy: old.Pol()})
				return nil
			}
			refused(t, "uncertain shutdown", d.DoAs(1000, helperipc.Request{Op: helperipc.OpStop, Name: "demo", ExpectedInstance: first.Instance}))
			if h.did("stop demo") {
				t.Fatal("forced stop after uncertainty")
			}
			if v, ok := d.VMs.ByName("demo"); !ok || (replace && v.Instance != "replacement") {
				t.Fatal("lost the live VM")
			}
		})
	}
}

func TestScopedStopDoesNotReleaseExecutionHolds(t *testing.T) {
	d, _ := newControlLife(t)
	vm := must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStart, Policy: polNamed("job"), Image: "base"})).VMs[0]
	must(t, changeControl(d, 1000, false, helperipc.ControlVMsPause))
	d.ShutdownInstance = func(string, string) error { t.Fatal("shutdown ran paused CPUs"); return nil }
	refused(t, "held stop", d.DoAs(1000, helperipc.Request{Op: helperipc.OpStop, Name: "job", ExpectedInstance: vm.Instance}))
	if !controlStateOf(t, d, 1000, false).VMs {
		t.Fatal("pause hold was released")
	}
}

// A forced stop with an instance turns off that instance only. A VM that took
// the name in the meantime keeps running.
func TestScopedForcedStopTouchesOnlyItsInstance(t *testing.T) {
	d, h := newLife(t)
	first := must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStart, Policy: pol, Image: "base", Forget: true})).VMs[0]
	refused(t, "another owner", d.DoAs(2000, helperipc.Request{Op: helperipc.OpStop, Name: "demo", ExpectedInstance: first.Instance, Force: true}))
	refused(t, "a wrong instance", d.DoAs(1000, helperipc.Request{Op: helperipc.OpStop, Name: "demo", ExpectedInstance: "other", Force: true}))
	if h.did("stop demo") {
		t.Fatal("a refused forced stop turned the VM off")
	}
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStop, Name: "demo", ExpectedInstance: first.Instance, Force: true}))
	if !h.did("stop demo") {
		t.Fatal("the forced stop did not turn the VM off")
	}
	if _, ok := d.VMs.ByName("demo"); ok {
		t.Fatal("the stopped VM is still routed")
	}
	if _, ok := d.saved().Get("demo"); ok {
		t.Fatal("a VM started with -rm kept its definition")
	}
	// A replacement under the same name is a different instance.
	second := must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStart, Policy: pol, Image: "base"})).VMs[0]
	refused(t, "the earlier instance", d.DoAs(1000, helperipc.Request{Op: helperipc.OpStop, Name: "demo", ExpectedInstance: first.Instance, Force: true}))
	if v, ok := d.VMs.ByName("demo"); !ok || v.Instance != second.Instance {
		t.Fatal("the replacement was stopped")
	}
	h.mu.Lock()
	_, live := h.vms["demo"]
	h.mu.Unlock()
	if !live {
		t.Fatal("the helper stopped the replacement")
	}
}

// A saved definition that no longer checks out, such as one whose policy has
// an egress rule without access, keeps its file and its name: a new VM cannot
// take the name, and only its owner or root removes it.
func TestUnreadableDefinitionKeepsItsName(t *testing.T) {
	d, _ := newLife(t)
	dir := t.TempDir()
	old := strings.Replace(pol, `"network":{}`, `"network":{"egress":[{"host":"example.com","ports":[443]}]}`, 1)
	if old == pol {
		t.Fatal("test bug: pol has no network object")
	}
	data, err := json.Marshal(map[string]any{"name": "demo", "image": "base", "policy": old, "owner": 1000})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "demo.json"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	d.Saved, err = OpenSaved(dir, d.Log)
	if err != nil {
		t.Fatal(err)
	}
	if reason, owner, ok := d.saved().Unreadable("demo"); !ok || owner != 1000 || !strings.Contains(reason, "access") {
		t.Fatalf("unreadable: %q %d %v", reason, owner, ok)
	}
	r := d.DoAs(1000, helperipc.Request{Op: helperipc.OpCreate, Policy: pol, Image: "base"})
	if r.Error == "" || !strings.Contains(r.Error, "cannot be read") {
		t.Fatalf("create over an unreadable definition: %+v", r)
	}
	if got, _ := os.ReadFile(filepath.Join(dir, "demo.json")); string(got) != string(data) {
		t.Fatal("the unreadable file was changed")
	}
	refused(t, "another owner", d.DoAs(2000, helperipc.Request{Op: helperipc.OpRemove, Name: "demo"}))
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpRemove, Name: "demo"}))
	if _, err := os.Stat(filepath.Join(dir, "demo.json")); !os.IsNotExist(err) {
		t.Fatalf("file stayed: %v", err)
	}
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpCreate, Policy: pol, Image: "base"}))
}
