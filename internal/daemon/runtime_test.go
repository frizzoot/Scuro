package daemon

import (
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"

	"scuro/internal/chansec"
	"scuro/internal/helperipc"
)

// The helper boundary itself is tested in helper/runtime_test.go. This fixture
// makes a second daemon use only helper records and on-disk control intent.
type runtimeHelper struct {
	mu        sync.Mutex
	life      *lifeHelper
	data      map[string][]byte
	trust     map[string]string
	loadAlter func(*helperipc.Response)
}

func (h *runtimeHelper) Do(req helperipc.Request) (*helperipc.Response, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if req.Op == helperipc.OpRuntimeSave || req.Op == helperipc.OpRuntimeLoad {
		h.life.mu.Lock()
		v, ok := h.life.vms[req.Name]
		h.life.mu.Unlock()
		if !ok || v.Instance != req.ExpectedInstance {
			return &helperipc.Response{Error: "wrong live instance"}, nil
		}
		r := &helperipc.Response{VMs: []helperipc.VMInfo{v}}
		if req.Op == helperipc.OpRuntimeSave {
			h.data[v.Instance] = append([]byte(nil), req.Runtime...)
			h.trust[v.Instance] = req.TrustKey
		} else {
			r.Runtime = append([]byte(nil), h.data[v.Instance]...)
			r.RuntimeTrust = h.trust[v.Instance]
			if h.loadAlter != nil {
				h.loadAlter(r)
			}
		}
		return r, nil
	}
	r, err := h.life.Do(req)
	if err == nil && r.Error == "" && req.Op == helperipc.OpStart {
		v := r.VMs[0]
		v.PID = 123
		h.life.mu.Lock()
		h.life.vms[v.Name] = v
		h.life.mu.Unlock()
		r.VMs[0] = v
	}
	return r, err
}

func newRuntimeDaemon(t *testing.T) (*Daemon, *runtimeHelper, string) {
	t.Helper()
	d, h := newLife(t)
	rh := &runtimeHelper{life: h, data: map[string][]byte{}, trust: map[string]string{}}
	d.Helper = rh
	d.RecoverRuntime = true
	var err error
	d.ID, err = chansec.NewIdentity("router.scuro")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	d.Controls = OpenControls(dir)
	d.Saved, err = OpenSaved(dir, d.Log)
	if err != nil {
		t.Fatal(err)
	}
	return d, rh, dir
}
func replacementDaemon(t *testing.T, old *Daemon, h Helper, dir string) *Daemon {
	t.Helper()
	s, err := OpenSaved(dir, old.Log)
	if err != nil {
		t.Fatal(err)
	}
	return &Daemon{Helper: h, ID: old.ID, RecoverRuntime: true, VMs: NewRegistry(), Saved: s, Controls: OpenControls(dir), Log: old.Log}
}

func TestRuntimeRecoveryUsesLiveOwnerPolicyAndDurableHolds(t *testing.T) {
	d, h, dir := newRuntimeDaemon(t)
	wide := strings.Replace(pol, `"network":{}`, `"network":{"egress":[{"host":"example.com","ports":[443],"access":"full"},{"host":"other.example","ports":[443],"access":"full"}]}`, 1)
	start := must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStart, Image: "base", Policy: wide}))
	v, _ := d.VMs.ByName("demo")
	agent, _ := chansec.NewIdentity("agent")
	if err := v.EnrollIdentity(agent.Public, nil); err != nil {
		t.Fatal(err)
	}
	narrow := strings.Replace(wide, `,{"host":"other.example","ports":[443],"access":"full"}`, "", 1)
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpApply, Policy: narrow}))
	wantHash := v.Pol().Hash()
	// A stale saved definition is not authority over the surviving VM.
	if err := d.saved().Put(SavedVM{Name: "demo", Image: "base", Owner: 2000, Policy: wide}); err != nil {
		t.Fatal(err)
	}
	must(t, changeControl(d, 1000, false, helperipc.ControlNetworkBlock))
	must(t, changeControl(d, 1000, false, helperipc.ControlVMsPause))
	next := replacementDaemon(t, d, h, dir)
	next.ReconcileControls()
	if err := next.RestoreRunning(); err != nil {
		t.Fatal(err)
	}
	restored, ok := next.VMs.ByName("demo")
	if !ok || restored.Instance != start.VMs[0].Instance || restored.Owner != 1000 || restored.Pol().Hash() != wantHash || !restored.Key().Equal(agent.Public) {
		t.Fatal("runtime authority was replaced by a saved definition")
	}
	status := must(t, next.DoAs(1000, helperipc.Request{Op: helperipc.OpControlStatus})).Control
	if !status.Network || !status.VMs || !status.TrafficBlocked || len(status.VM) != 1 || status.VM[0].State != helperipc.StatePaused {
		t.Fatal("restart lifted durable holds")
	}
	refused(t, "other owner logs", next.DoAs(2000, helperipc.Request{Op: helperipc.OpLogs, Name: "demo"}))
	if sv, _ := next.saved().Get("demo"); sv.Owner != 1000 || sv.Policy != string(mustJSON(t, restored.Pol())) {
		t.Fatal("saved definition was not reconciled from live authority")
	}
	// Startup never resumes a guest; releasing one hold preserves the other.
	must(t, changeControl(next, 1000, false, helperipc.ControlVMsResume))
	if !next.Controls.TrafficBlocked(1000) {
		t.Fatal("resume removed network hold")
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestRuntimeRecoveryRetainsUncertainVMWithoutEnrollmentOrOwnerGuess(t *testing.T) {
	for _, mode := range []string{"missing", "reused instance", "different router", "different owner", "malformed"} {
		t.Run(mode, func(t *testing.T) {
			d, h, dir := newRuntimeDaemon(t)
			must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStart, Image: "base", Policy: pol}))
			v, _ := d.VMs.ByName("demo")
			agent, _ := chansec.NewIdentity("agent")
			if err := v.EnrollIdentity(agent.Public, nil); err != nil {
				t.Fatal(err)
			}
			h.loadAlter = func(r *helperipc.Response) {
				switch mode {
				case "missing":
					r.Runtime = nil
				case "reused instance":
					r.VMs[0].Instance = "other"
				case "different router":
					r.RuntimeTrust = "other"
				case "different owner":
					uid := 2000
					r.VMs[0].OwnerUID = &uid
				case "malformed":
					r.Runtime = []byte(`{}`)
				}
			}
			next := replacementDaemon(t, d, h, dir)
			if err := next.RestoreRunning(); err != nil {
				t.Fatal(err)
			}
			if _, ok := next.VMs.ByName("demo"); ok {
				t.Fatal("uncertain VM became routable")
			}
			if len(next.recoveryProblems) != 1 || h.life.did("stop demo") || h.life.did("resume demo") {
				t.Fatal("uncertain live state was changed")
			}
			if err := next.canManage(1000, "demo"); err != nil {
				t.Fatal("live helper owner lost management")
			}
			if err := next.canManage(2000, "demo"); err == nil {
				t.Fatal("saved owner overrode live helper owner")
			}
			if err := next.saved().Put(SavedVM{Name: "demo", Image: "base", Owner: 2000, Policy: pol}); err != nil {
				t.Fatal(err)
			}
			refused(t, "foreign saved clone", next.DoAs(1000, helperipc.Request{Op: helperipc.OpClone, Name: "demo", NewName: "copy"}))
			refused(t, "unrecovered live info", next.DoAs(1000, helperipc.Request{Op: helperipc.OpInfo, Name: "demo"}))
			refused(t, "unrecovered live apply", next.DoAs(1000, helperipc.Request{Op: helperipc.OpApply, Policy: pol}))
		})
	}
}

func TestRuntimeRecordsAreNotCLIResources(t *testing.T) {
	d, h, _ := newRuntimeDaemon(t)
	for _, uid := range []int{0, 1000, 2000} {
		for _, req := range []helperipc.Request{
			{Op: helperipc.OpRuntimeLoad, Name: "demo"},
			{Op: helperipc.OpRuntimeSave, Name: "demo", Runtime: []byte("private")},
			{Op: helperipc.OpStart, Policy: pol, Image: "base", Runtime: []byte("private")},
		} {
			r := d.DoAs(uid, req)
			if r.Error == "" || len(r.Runtime) > 0 {
				t.Fatal("CLI exposed a runtime record")
			}
		}
	}
	if len(h.life.ops) != 0 {
		t.Fatal("CLI runtime request reached helper")
	}
}

func TestRegistrySyncRejectsReusedNameAndCID(t *testing.T) {
	d, _, _ := newRuntimeDaemon(t)
	start := must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStart, Image: "base", Policy: pol}))
	changed := start.VMs[0]
	changed.Instance = "replacement"
	d.VMs.Sync([]helperipc.VMInfo{changed})
	if _, ok := d.VMs.ByName("demo"); ok {
		t.Fatal("same name/CID retained stale routing identity")
	}
}

func TestRuntimeRecoveryRequiresInventoryAndDurableControls(t *testing.T) {
	d, _, _ := newRuntimeDaemon(t)
	d.Helper = helperFunc(func(helperipc.Request) (*helperipc.Response, error) { return nil, errors.New("unavailable") })
	if d.RestoreRunning() == nil {
		t.Fatal("helper uncertainty accepted as empty inventory")
	}
	d.Controls = OpenControls("")
	if d.RestoreRunning() == nil {
		t.Fatal("non-durable control state accepted for recovery")
	}
}

// A daemon restart keeps the saved policy for the next start. The live
// rules may be wider after an apply whose save failed, or differ on purpose
// after an apply that carried a saved copy; neither becomes the saved
// policy without the preview and question of an apply.
func TestRuntimeRecoveryKeepsSavedNextStartPolicy(t *testing.T) {
	wide := strings.Replace(pol, `"network":{}`, `"network":{"egress":[{"host":"example.com","ports":[443],"access":"full"}]}`, 1)
	for _, mode := range []string{"failed save", "saved copy"} {
		t.Run(mode, func(t *testing.T) {
			d, h, dir := newRuntimeDaemon(t)
			first := pol
			if mode == "saved copy" {
				first = wide
			}
			must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStart, Image: "base", Policy: first}))
			v, _ := d.VMs.ByName("demo")
			agent, _ := chansec.NewIdentity("agent")
			if err := v.EnrollIdentity(agent.Public, nil); err != nil {
				t.Fatal(err)
			}
			switch mode {
			case "failed save":
				// The live apply succeeds; its save is lost, as when the
				// state directory cannot be written.
				must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpApply, Policy: wide}))
				sv, _ := d.saved().Get("demo")
				sv.Policy = pol
				if err := d.saved().Put(sv); err != nil {
					t.Fatal(err)
				}
			case "saved copy":
				// The saved rules already differ; the apply removes the
				// route from the saved copy only and keeps the live rules.
				sv, _ := d.saved().Get("demo")
				sv.Policy = strings.Replace(pol, `"network":{}`, `"network":{"routes":[{"to":"api","port":8080}]}`, 1)
				if err := d.saved().Put(sv); err != nil {
					t.Fatal(err)
				}
				row := must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpPolicies, Name: "demo"})).Policies[0]
				must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpApply, Policy: row.Text, ApplyBase: row.Base, SavedPolicy: pol, SavedBase: row.SavedBase}))
			}
			if sv, _ := d.saved().Get("demo"); sv.Policy != pol {
				t.Fatalf("setup: saved %s", sv.Policy)
			}
			next := replacementDaemon(t, d, h, dir)
			next.Shutdown = func(name string) error { go h.life.exit(name); return nil }
			if err := next.RestoreRunning(); err != nil {
				t.Fatal(err)
			}
			restored, ok := next.VMs.ByName("demo")
			if !ok || len(restored.Pol().Network.Egress) != 1 {
				t.Fatal("the live rules were not reconnected")
			}
			if sv, _ := next.saved().Get("demo"); sv.Policy != pol || sv.Owner != 1000 || sv.Instance != restored.Instance {
				t.Fatalf("daemon restart replaced the saved next-start policy: %s", sv.Policy)
			}
			must(t, next.DoAs(1000, helperipc.Request{Op: helperipc.OpStop, Name: "demo"}))
			must(t, next.DoAs(1000, helperipc.Request{Op: helperipc.OpStartSaved, Name: "demo"}))
			if h.life.started.Policy != pol {
				t.Fatalf("the next start used %s", h.life.started.Policy)
			}
		})
	}
}
