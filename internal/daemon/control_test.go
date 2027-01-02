package daemon

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"scuro/internal/helperipc"
)

func newControlLife(t *testing.T) (*Daemon, *lifeHelper) {
	t.Helper()
	d, h := newLife(t)
	d.Controls = OpenControls(t.TempDir())
	return d, h
}
func changeControl(d *Daemon, uid int, all bool, action string) helperipc.Response {
	return d.DoAs(uid, helperipc.Request{Op: helperipc.OpControl, All: all, ControlAction: action})
}
func controlStateOf(t *testing.T, d *Daemon, uid int, all bool) *helperipc.ControlStatus {
	t.Helper()
	r := d.DoAs(uid, helperipc.Request{Op: helperipc.OpControlStatus, All: all})
	if r.Error != "" || r.Control == nil {
		t.Fatalf("status: %+v", r)
	}
	return r.Control
}
func TestControlOwnershipAndIndependentHolds(t *testing.T) {
	d, h := newControlLife(t)
	for name, uid := range map[string]int{"alice": 1000, "bob": 2000, "root": 0} {
		must(t, d.DoAs(uid, helperipc.Request{Op: helperipc.OpStart, Policy: polNamed(name), Image: "base"}))
	}
	// A manually paused VM is never resumed by a safety release.
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStart, Policy: polNamed("manual"), Image: "base"}))
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpPause, Name: "manual"}))
	d.NoOwners = true // this insecure option must not broaden control scope
	refused(t, "whole host", changeControl(d, 1000, true, helperipc.ControlVMsPause))
	must(t, changeControl(d, 1000, false, helperipc.ControlNetworkBlock))
	must(t, changeControl(d, 1000, false, helperipc.ControlVMsPause))
	if h.vms["alice"].State != helperipc.StatePaused || h.vms["bob"].State != helperipc.StateRunning {
		t.Fatal("pause crossed owner boundary")
	}
	for _, v := range must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpControlStatus})).Control.VM {
		if !v.Managed || v.Resumes != (v.Name == "alice") {
			t.Errorf("%+v", v)
		}
	}
	if d.Controls.TrafficBlocked(2000) {
		t.Fatal("blocked unrelated user")
	}
	for _, req := range []helperipc.Request{
		{Op: helperipc.OpStart, Policy: polNamed("new"), Image: "base"}, {Op: helperipc.OpStartSaved, Name: "alice"},
		{Op: helperipc.OpRestart, Name: "alice", Force: true}, {Op: helperipc.OpResume, Name: "alice"}, {Op: helperipc.OpStop, Name: "alice"},
	} {
		refused(t, req.Op, d.DoAs(1000, req))
	}
	if h.vms["alice"].State != helperipc.StatePaused {
		t.Fatal("refused operation ran paused CPUs")
	}
	must(t, changeControl(d, 0, true, helperipc.ControlVMsPause))
	must(t, changeControl(d, 1000, false, helperipc.ControlVMsResume))
	if h.vms["alice"].State != helperipc.StatePaused {
		t.Fatal("personal release overrode host hold")
	}
	must(t, changeControl(d, 0, true, helperipc.ControlVMsResume))
	if h.vms["alice"].State != helperipc.StateRunning || h.vms["manual"].State != helperipc.StatePaused {
		t.Fatal("resume did not preserve original states")
	}
	if !d.Controls.TrafficBlocked(1000) || d.Controls.TrafficBlocked(2000) {
		t.Fatal("resume changed independent network block")
	}
	must(t, changeControl(d, 1000, false, helperipc.ControlNetworkRestore))
	if d.Controls.TrafficBlocked(1000) {
		t.Fatal("network stayed blocked after final release")
	}
}
func TestControlRestartRetainsPauseAndOwner(t *testing.T) {
	d, h := newControlLife(t)
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStart, Policy: polNamed("alice"), Image: "base"}))
	must(t, changeControl(d, 1000, false, helperipc.ControlVMsPause))
	dir := filepath.Dir(d.Controls.dir)
	d2 := &Daemon{Helper: h, VMs: NewRegistry(), Log: d.Log, Controls: OpenControls(dir)}
	d2.ReconcileControls()
	if h.vms["alice"].State != helperipc.StatePaused || !d2.Controls.TrafficBlocked(1000) {
		t.Fatal("restart lost hold")
	}
	if s := controlStateOf(t, d2, 1000, false); len(s.VM) != 1 {
		t.Fatalf("lost verified owner: %+v", s)
	}
	must(t, changeControl(d2, 1000, false, helperipc.ControlVMsResume))
	if h.vms["alice"].State != helperipc.StateRunning {
		t.Fatal("explicit resume failed")
	}
}
func TestControlNeverResumesReplacementOrStoppedVM(t *testing.T) {
	d, h := newControlLife(t)
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStart, Policy: polNamed("alice"), Image: "base"}))
	must(t, changeControl(d, 1000, false, helperipc.ControlVMsPause))
	h.mu.Lock()
	v := h.vms["alice"]
	v.Instance = "replacement"
	v.State = helperipc.StatePaused
	h.vms["alice"] = v
	h.mu.Unlock()
	must(t, changeControl(d, 1000, false, helperipc.ControlVMsResume))
	if h.vms["alice"].State != helperipc.StatePaused {
		t.Fatal("resumed replacement")
	}
	must(t, changeControl(d, 1000, false, helperipc.ControlVMsPause))
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStop, Name: "alice", Force: true}))
	must(t, changeControl(d, 1000, false, helperipc.ControlVMsResume))
	if len(h.vms) != 0 {
		t.Fatal("recreated stopped VM")
	}
}

type failedControlHelper struct {
	base *lifeHelper
	fail bool
}

func (h *failedControlHelper) Do(r helperipc.Request) (*helperipc.Response, error) {
	if r.Op == helperipc.OpResume && h.fail {
		return nil, errors.New("QMP unavailable")
	}
	return h.base.Do(r)
}
func TestControlPartialReleaseIsRetryableAndNeverAutomatic(t *testing.T) {
	d, h := newControlLife(t)
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStart, Policy: polNamed("alice"), Image: "base"}))
	must(t, changeControl(d, 1000, false, helperipc.ControlVMsPause))
	f := &failedControlHelper{base: h, fail: true}
	d.Helper = f
	refused(t, "failed resume", changeControl(d, 1000, false, helperipc.ControlVMsResume))
	st := controlStateOf(t, d, 1000, false)
	if !st.Releasing || !st.TrafficBlocked || st.VM[0].Problem == "" {
		t.Fatalf("hid failure: %+v", st)
	}
	d.Controls = OpenControls(filepath.Dir(d.Controls.dir))
	f.fail = false
	before := len(h.ops)
	d.ReconcileControls()
	if len(h.ops) != before || h.vms["alice"].State != helperipc.StatePaused {
		t.Fatal("restart automatically continued an interrupted release")
	}
	must(t, changeControl(d, 1000, false, helperipc.ControlVMsResume))
	if d.Controls.TrafficBlocked(1000) || h.vms["alice"].State != helperipc.StateRunning {
		t.Fatal("retry failed")
	}
}
func TestControlStateDamageAndUnavailablePersistence(t *testing.T) {
	for name, data := range map[string]string{"bad": "{", "version": `{"version":2,"holds":{},"targets":{}}`, "trailing": `{"version":1,"holds":{},"targets":{}} {}`, "unknown": `{"version":1,"holds":{},"targets":{},"extra":true}`, "scope": `{"version":1,"holds":{"-2":{}},"targets":{}}`} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			c := OpenControls(dir)
			if err := os.WriteFile(filepath.Join(c.dir, "state.json"), []byte(data), 0600); err != nil {
				t.Fatal(err)
			}
			c = OpenControls(dir)
			if !c.TrafficBlocked(1234) || !c.executionHeld(0) || c.changeable() == nil {
				t.Fatal("corrupt state failed open")
			}
		})
	}
	d, _ := newLife(t)
	d.Controls = OpenControls("")
	refused(t, "volatile hold", changeControl(d, 1000, false, helperipc.ControlNetworkBlock))
	d, _ = newControlLife(t)
	if err := os.Remove(d.Controls.dir); err != nil {
		t.Fatal(err)
	}
	refused(t, "failed save", changeControl(d, 1000, false, helperipc.ControlNetworkBlock))
	if !d.Controls.TrafficBlocked(1000) {
		t.Fatal("write failure allowed traffic")
	}
}
func TestControlRejectsExtraAuthorityAndRacingChanges(t *testing.T) {
	d, _ := newControlLife(t)
	for _, r := range []helperipc.Request{{Op: helperipc.OpControl, ControlAction: helperipc.ControlNetworkBlock, Owner: 2000}, {Op: helperipc.OpControlStatus, ControlAction: helperipc.ControlVMsResume}, {Op: helperipc.OpControl, ControlAction: "unknown"}, {Op: helperipc.OpResume, Name: "alice", ExpectedInstance: "x"}} {
		if got := d.DoAs(1000, r); got.Error == "" {
			t.Fatalf("accepted %+v", r)
		}
	}
	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func(uid int) {
			defer wg.Done()
			for _, a := range []string{helperipc.ControlNetworkBlock, helperipc.ControlVMsPause, helperipc.ControlVMsResume, helperipc.ControlNetworkRestore} {
				r := changeControl(d, uid, false, a)
				if r.Error != "" {
					t.Errorf("change: %s", r.Error)
				}
			}
		}(1000 + i)
	}
	wg.Wait()
	for i := 0; i < 12; i++ {
		if d.Controls.TrafficBlocked(1000 + i) {
			t.Fatal("lost concurrent release")
		}
	}
}

func TestControlRequiresHelperInstance(t *testing.T) {
	d, h := newControlLife(t)
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStart, Policy: polNamed("alice"), Image: "base"}))
	v := h.vms["alice"]
	v.Instance = ""
	h.vms["alice"] = v
	r := changeControl(d, 1000, false, helperipc.ControlVMsPause)
	if !strings.Contains(r.Error, "scuro-helper is too old") || !d.Controls.TrafficBlocked(1000) || h.vms["alice"].State != helperipc.StateRunning {
		t.Fatalf("unsafe old-helper fallback: %+v", r)
	}
}

type blockedStartControlHelper struct {
	base             *lifeHelper
	entered, release chan struct{}
}

func (h *blockedStartControlHelper) Do(req helperipc.Request) (*helperipc.Response, error) {
	if req.Op == helperipc.OpStart {
		close(h.entered)
		<-h.release
	}
	return h.base.Do(req)
}
func TestControlCoversStartAlreadyInFlight(t *testing.T) {
	d, h := newControlLife(t)
	b := &blockedStartControlHelper{base: h, entered: make(chan struct{}), release: make(chan struct{})}
	d.Helper = b
	started := make(chan helperipc.Response, 1)
	go func() {
		started <- d.DoAs(1000, helperipc.Request{Op: helperipc.OpStart, Policy: polNamed("alice"), Image: "base"})
	}()
	<-b.entered
	gated := make(chan struct{}, 1)
	d.CutTraffic = func() int { gated <- struct{}{}; return 0 }
	paused := make(chan helperipc.Response, 1)
	go func() { paused <- changeControl(d, 1000, false, helperipc.ControlVMsPause) }()
	select {
	case <-gated:
	case <-time.After(3 * time.Second):
		t.Fatal("in-flight start prevented network block")
	}
	if !d.Controls.TrafficBlocked(1000) {
		t.Fatal("traffic gate was not published first")
	}
	close(b.release)
	must(t, <-started)
	must(t, <-paused)
	if h.vms["alice"].State != helperipc.StatePaused {
		t.Fatal("missed VM started during activation")
	}
}
func TestControlStateRejectsLinksModesAndOversize(t *testing.T) {
	for _, kind := range []string{"symlink", "mode", "oversize", "fifo"} {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			c := OpenControls(dir)
			p := filepath.Join(c.dir, "state.json")
			switch kind {
			case "symlink":
				if err := os.Symlink(filepath.Join(dir, "not-state"), p); err != nil {
					t.Fatal(err)
				}
			case "mode":
				if err := os.WriteFile(p, []byte(`{"version":1,"holds":{},"targets":{}}`), 0600); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(p, 0644); err != nil {
					t.Fatal(err)
				}
			case "oversize":
				if err := os.WriteFile(p, []byte(strings.Repeat(" ", helperipc.MaxFrame+1)), 0600); err != nil {
					t.Fatal(err)
				}
			case "fifo":
				if err := syscall.Mkfifo(p, 0600); err != nil {
					t.Fatal(err)
				}
			}
			c = OpenControls(dir)
			if !c.TrafficBlocked(123) || !c.executionHeld(123) || c.changeable() == nil {
				t.Fatal("unsafe state failed open")
			}
		})
	}
}

type failedPauseControlHelper struct{ base *lifeHelper }

func (h failedPauseControlHelper) Do(req helperipc.Request) (*helperipc.Response, error) {
	if req.Op == helperipc.OpPause {
		return &helperipc.Response{Error: "pause unavailable"}, nil
	}
	return h.base.Do(req)
}
func TestControlFailedPauseRetainsNetworkAndShowsRunningVM(t *testing.T) {
	d, h := newControlLife(t)
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStart, Policy: polNamed("alice"), Image: "base"}))
	d.Helper = failedPauseControlHelper{h}
	refused(t, "failed pause", changeControl(d, 1000, false, helperipc.ControlVMsPause))
	st := controlStateOf(t, d, 1000, false)
	if !st.VMs || !st.TrafficBlocked || len(st.VM) != 1 || st.VM[0].State != helperipc.StateRunning || !strings.Contains(st.VM[0].Problem, "pause unavailable") {
		t.Fatalf("failure was hidden: %+v", st)
	}
}

func TestControlRequestsRejectVaultStreamFields(t *testing.T) {
	d, _ := newControlLife(t)
	for _, field := range []string{"recipient", "identity"} {
		req := helperipc.Request{Op: helperipc.OpControl, ControlAction: helperipc.ControlNetworkBlock}
		if field == "recipient" {
			req.BackupRecipient = "not-a-recipient"
		} else {
			req.BackupIdentity = []byte("not-an-identity")
		}
		refused(t, field, d.DoAs(1000, req))
		if d.Controls.TrafficBlocked(1000) {
			t.Fatal("invalid request changed workload controls")
		}
	}
}

// The router reads the holds for every connection while a pause or a resume
// goes through its steps. Run with -race, this also catches a shared map.
func TestControlReadsDuringChanges(t *testing.T) {
	d, _ := newControlLife(t)
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStart, Policy: polNamed("alice"), Image: "base"}))
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
					d.Controls.TrafficBlocked(1000)
					d.Controls.executionHeld(1000)
					d.Controls.snapshot()
				}
			}
		})
	}
	for range 25 {
		must(t, changeControl(d, 1000, false, helperipc.ControlVMsPause))
		must(t, changeControl(d, 1000, false, helperipc.ControlVMsResume))
	}
	close(stop)
	wg.Wait()
}

func TestControlSaveKeepsItsOwnCopy(t *testing.T) {
	c := OpenControls(t.TempDir())
	s, _ := c.snapshot()
	s.Holds[1000] = controlHold{VMs: true}
	if err := c.save(s, true); err != nil {
		t.Fatal(err)
	}
	// A release takes effect only when it is saved.
	s.Holds[1000] = controlHold{}
	if !c.executionHeld(1000) {
		t.Fatal("an unsaved change released the hold")
	}
	if err := c.save(s, false); err != nil {
		t.Fatal(err)
	}
	if c.executionHeld(1000) {
		t.Fatal("the saved release did not take effect")
	}
}
