package daemon

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"scuro/internal/helperipc"
	"scuro/internal/policy"
)

// lifeHelper is a fake helper that tracks running VMs and their state.
type lifeHelper struct {
	mu       sync.Mutex
	vms      map[string]helperipc.VMInfo
	next     uint32
	ops      []string
	retained map[string]bool // kept vaults, owned by whoever asks
	disks    map[string]bool // kept imported disks, owned by whoever asks
	started  helperipc.Request
	// ignorePower makes a guest that ignores the power button.
	ignorePower bool
}

func (f *lifeHelper) Do(req helperipc.Request) (*helperipc.Response, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := helperipc.CheckHelperFields(req); err != nil {
		return &helperipc.Response{Error: err.Error()}, nil // as the helper answers
	}
	f.ops = append(f.ops, req.Op+" "+req.Name)
	switch req.Op {
	case helperipc.OpStorageNameCheck:
		if f.retained[req.Name] || f.disks[req.Name] {
			return &helperipc.Response{Error: "helper: " + helperipc.StorageKept}, nil
		}
		return &helperipc.Response{}, nil
	case helperipc.OpVaults:
		var out []helperipc.VaultInfo
		for n := range f.retained {
			out = append(out, helperipc.VaultInfo{Name: n, OwnerUID: req.Owner})
		}
		return &helperipc.Response{Vaults: out}, nil
	case helperipc.OpDisks:
		var out []helperipc.DiskInfo
		for n := range f.disks {
			out = append(out, helperipc.DiskInfo{Name: n, OwnerUID: req.Owner})
		}
		return &helperipc.Response{Disks: out}, nil
	case helperipc.OpStart:
		f.started = req
		p, err := policy.Parse([]byte(req.Policy))
		if err != nil {
			return &helperipc.Response{Error: err.Error()}, nil
		}
		if req.RequireNewVault && f.retained[p.Name] {
			return &helperipc.Response{Error: "this name has a retained vault"}, nil
		}
		if _, dup := f.vms[p.Name]; dup {
			return &helperipc.Response{Error: "helper: " + p.Name + " is already running"}, nil
		}
		f.next++
		v := helperipc.VMInfo{Instance: fmt.Sprintf("%026d", f.next), OwnerUID: &req.Owner, PID: int(1000 + f.next), Name: p.Name, CID: 100 + f.next, Image: req.Image, State: helperipc.StateRunning}
		if p.Network.EndToEndOn() && req.Image != "imported" { // as the real helper reports it
			v.EndToEnd = helperipc.EndToEndOn
		}
		v.NoAgent = req.Image == "imported" // an imported disk image has no agent
		f.vms[p.Name] = v
		return &helperipc.Response{VMs: []helperipc.VMInfo{v}}, nil
	case helperipc.OpStop:
		v, ok := f.vms[req.Name]
		if !ok {
			return &helperipc.Response{Error: "helper: " + req.Name + " is not running"}, nil
		}
		if req.ExpectedInstance != "" && v.Instance != req.ExpectedInstance {
			return &helperipc.Response{Error: "different VM instance"}, nil
		}
		delete(f.vms, req.Name)
		return &helperipc.Response{}, nil
	case helperipc.OpPowerdown:
		v, ok := f.vms[req.Name]
		if !ok {
			return &helperipc.Response{Error: "helper: " + req.Name + " is not running"}, nil
		}
		if req.ExpectedInstance != "" && v.Instance != req.ExpectedInstance {
			return &helperipc.Response{Error: "different VM instance"}, nil
		}
		if !f.ignorePower {
			go f.exit(req.Name)
		}
		return &helperipc.Response{}, nil
	case helperipc.OpPause, helperipc.OpResume:
		v, ok := f.vms[req.Name]
		if !ok {
			return &helperipc.Response{Error: "helper: " + req.Name + " is not running"}, nil
		}
		if req.ExpectedInstance != "" && v.Instance != req.ExpectedInstance {
			return &helperipc.Response{Error: "different VM instance"}, nil
		}
		v.State = helperipc.StateRunning
		if req.Op == helperipc.OpPause {
			v.State = helperipc.StatePaused
		}
		f.vms[req.Name] = v
		return &helperipc.Response{}, nil
	case helperipc.OpList:
		var out []helperipc.VMInfo
		for _, v := range f.vms {
			out = append(out, v)
		}
		return &helperipc.Response{VMs: out}, nil
	}
	return &helperipc.Response{Error: "unexpected op " + req.Op}, nil
}

// exit makes a VM power off by itself, as the agent does after a clean stop.
func (f *lifeHelper) exit(name string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.vms, name)
}

func (f *lifeHelper) did(op string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, o := range f.ops {
		if o == op {
			return true
		}
	}
	return false
}

func polNamed(name string) string { return strings.Replace(pol, `"demo"`, `"`+name+`"`, 1) }

func newLife(t *testing.T) (*Daemon, *lifeHelper) {
	t.Helper()
	stopPoll = 10 * time.Millisecond
	h := &lifeHelper{vms: map[string]helperipc.VMInfo{}}
	d := &Daemon{Helper: h, VMs: NewRegistry(), Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	// A well-behaved agent: agrees, then the VM powers itself off.
	d.Shutdown = func(name string) error { go h.exit(name); return nil }
	return d, h
}

func must(t *testing.T, r helperipc.Response) helperipc.Response {
	t.Helper()
	if r.Error != "" {
		t.Fatal(r.Error)
	}
	return r
}

func refused(t *testing.T, what string, r helperipc.Response) {
	t.Helper()
	if r.Error == "" {
		t.Errorf("%s: accepted", what)
	}
}

func TestRunSavesAndStartAgain(t *testing.T) {
	d, h := newLife(t)
	run := helperipc.Request{Op: helperipc.OpStart, Policy: pol, Image: "base"}
	h.retained = map[string]bool{"demo": true}
	refused(t, "a new VM over retained storage", d.DoAs(1000, run))
	delete(h.retained, "demo")
	instance := must(t, d.DoAs(1000, run)).VMs[0].Instance
	r := must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStop, Name: "demo"}))
	if r.Log != "" {
		t.Fatalf("clean stop left a note: %q", r.Log)
	}
	if h.did("stop demo") {
		t.Fatal("a clean stop forced the VM off")
	}
	if _, ok := d.VMs.ByName("demo"); ok {
		t.Fatal("still registered")
	}
	refused(t, "stop a stopped VM", d.DoAs(1000, helperipc.Request{Op: helperipc.OpStop, Name: "demo"}))

	ps := must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpList}))
	if len(ps.VMs) != 0 {
		t.Fatalf("ps lists a stopped VM: %+v", ps.VMs)
	}
	ps = must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpList, All: true}))
	if len(ps.VMs) != 1 || ps.VMs[0].State != helperipc.StateStopped || ps.VMs[0].Image != "base" {
		t.Fatalf("ps -a: %+v", ps.VMs)
	}

	refused(t, "a new VM over a saved VM", d.DoAs(1000, run))
	boot := helperipc.Request{Op: helperipc.OpStartSaved, Name: "demo", ExpectedInstance: "AnotherInstance"}
	refused(t, "start with a different saved instance", d.DoAs(1000, boot))
	boot.ExpectedInstance = instance
	r = must(t, d.DoAs(1000, boot))
	if len(r.VMs) != 1 || r.VMs[0].Name != "demo" {
		t.Fatalf("start: %+v", r)
	}
	if v, ok := d.VMs.ByName("demo"); !ok || v.Owner != 1000 || !v.EndToEnd {
		t.Fatal("not registered to its owner, with end-to-end on, after start")
	}
	refused(t, "start a running VM", d.DoAs(1000, helperipc.Request{Op: helperipc.OpStartSaved, Name: "demo"}))
	refused(t, "start an unknown VM", d.DoAs(1000, helperipc.Request{Op: helperipc.OpStartSaved, Name: "ghost"}))
}

func TestStopForcedWhenAgentCannotBeAsked(t *testing.T) {
	d, h := newLife(t)
	d.Shutdown = func(string) error { return errors.New("no answer") }
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStart, Policy: pol, Image: "base"}))
	r := must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStop, Name: "demo"}))
	if !strings.Contains(r.Log, "no answer") || !h.did("stop demo") {
		t.Fatalf("not forced, or no reason given: %q", r.Log)
	}
}

func TestStopForcedAfterTimeout(t *testing.T) {
	d, h := newLife(t)
	d.Shutdown = func(string) error { return nil } // agrees, never powers off
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStart, Policy: pol, Image: "base"}))
	start := time.Now()
	r := must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStop, Name: "demo", Timeout: 1}))
	if !strings.Contains(r.Log, "did not power off") || !h.did("stop demo") {
		t.Fatalf("not forced after the timeout: %q", r.Log)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatal("waited far longer than the timeout")
	}
	refused(t, "timeout too long", d.DoAs(1000, helperipc.Request{Op: helperipc.OpStop, Name: "demo", Timeout: helperipc.MaxStopTimeout + 1}))
}

func TestForceStopSkipsAgent(t *testing.T) {
	d, h := newLife(t)
	asked := false
	d.Shutdown = func(string) error { asked = true; return nil }
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStart, Policy: pol, Image: "base"}))
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStop, Name: "demo", Force: true}))
	if asked || !h.did("stop demo") {
		t.Fatal("force did not go straight to the helper")
	}
}

func TestPausedVMIsResumedForCleanStop(t *testing.T) {
	d, h := newLife(t)
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStart, Policy: pol, Image: "base"}))
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpPause, Name: "demo"}))
	ps := must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpList}))
	if ps.VMs[0].State != helperipc.StatePaused {
		t.Fatalf("state: %q", ps.VMs[0].State)
	}
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStop, Name: "demo"}))
	if !h.did("resume demo") || h.did("stop demo") {
		t.Fatalf("ops: %v", h.ops)
	}
}

func TestRestart(t *testing.T) {
	d, h := newLife(t)
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStart, Policy: pol, Image: "base"}))
	old, _ := d.VMs.ByName("demo")
	r := must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpRestart, Name: "demo"}))
	nv, ok := d.VMs.ByName("demo")
	if len(r.VMs) != 1 || !ok || nv == old || nv.CID == old.CID {
		t.Fatalf("not a fresh start: %+v", r)
	}
	// A6: an expected instance binds the restart to that boot. Another
	// boot under the name is left running.
	cur, _ := d.VMs.ByName("demo")
	refused(t, "restart of another boot", d.DoAs(1000, helperipc.Request{Op: helperipc.OpRestart, Name: "demo", ExpectedInstance: "not-" + cur.Instance}))
	if still, ok := d.VMs.ByName("demo"); !ok || still.Instance != cur.Instance {
		t.Fatal("a restart for another boot stopped this one")
	}
	r = must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpRestart, Name: "demo", ExpectedInstance: cur.Instance}))
	if len(r.VMs) != 1 || r.VMs[0].Instance == cur.Instance {
		t.Fatalf("restart of this boot: %+v", r)
	}
	// Restarting a stopped saved VM just starts it.
	h.exit("demo")
	d.VMs.Remove("demo")
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpRestart, Name: "demo"}))
}

func TestOwnersOfSavedVMs(t *testing.T) {
	d, _ := newLife(t)
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStart, Policy: pol, Image: "base"}))
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStop, Name: "demo"}))
	for op, req := range map[string]helperipc.Request{
		"start":  {Op: helperipc.OpStartSaved, Name: "demo"},
		"clone":  {Op: helperipc.OpClone, Name: "demo", NewName: "mine"},
		"rename": {Op: helperipc.OpLabel, Name: "demo", Label: "Mine"},
		"rm":     {Op: helperipc.OpRemove, Name: "demo"},
		"apply":  {Op: helperipc.OpApply, Policy: pol},
		"run":    {Op: helperipc.OpStart, Policy: pol, Image: "base"},
	} {
		refused(t, "another user's "+op, d.DoAs(2000, req))
	}
	// Root may, and the VM stays its owner's.
	must(t, d.DoAs(0, helperipc.Request{Op: helperipc.OpStartSaved, Name: "demo"}))
	if v, _ := d.VMs.ByName("demo"); v.Owner != 1000 {
		t.Fatalf("owner after root started it: %d", v.Owner)
	}
	refused(t, "another user's stop", d.DoAs(2000, helperipc.Request{Op: helperipc.OpStop, Name: "demo"}))
	refused(t, "another user's pause", d.DoAs(2000, helperipc.Request{Op: helperipc.OpPause, Name: "demo"}))
}

func TestCloneRenameRemove(t *testing.T) {
	d, h := newLife(t)
	h.retained = map[string]bool{"orphan": true}
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStart, Policy: pol, Image: "base"}))
	refused(t, "clone onto a retained vault", d.DoAs(1000, helperipc.Request{Op: helperipc.OpClone, Name: "demo", NewName: "orphan"}))
	// Cloning a running VM copies its definition only.
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpClone, Name: "demo", NewName: "copy", Image: "other-img"}))
	c, ok := d.saved().Get("copy")
	if !ok || c.Image != "other-img" || c.Owner != 1000 || nameOf(c.Policy) != "copy" {
		t.Fatalf("clone: %+v", c)
	}
	refused(t, "clone onto a saved name", d.DoAs(1000, helperipc.Request{Op: helperipc.OpClone, Name: "demo", NewName: "copy"}))
	refused(t, "clone to a bad name", d.DoAs(1000, helperipc.Request{Op: helperipc.OpClone, Name: "demo", NewName: "../x"}))
	refused(t, "clone an unknown VM", d.DoAs(1000, helperipc.Request{Op: helperipc.OpClone, Name: "ghost", NewName: "x"}))

	refused(t, "rm a running VM", d.DoAs(1000, helperipc.Request{Op: helperipc.OpRemove, Name: "demo"}))

	// A rename changes only the label, while running and with a vault too.
	r := must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpLabel, Name: "demo", Label: "Customer Portal"}))
	if len(r.VMs) != 1 || r.VMs[0].Name != "demo" || r.VMs[0].Label != "Customer Portal" {
		t.Fatalf("label reply: %+v", r.VMs)
	}
	if sv, _ := d.saved().Get("demo"); sv.Label != "Customer Portal" || sv.Policy != pol {
		t.Fatalf("label change touched more than the label: %+v", sv)
	}
	refused(t, "a label with a control character", d.DoAs(1000, helperipc.Request{Op: helperipc.OpLabel, Name: "demo", Label: "a\x1b[2Jb"}))
	refused(t, "an empty label", d.DoAs(1000, helperipc.Request{Op: helperipc.OpLabel, Name: "demo"}))
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStop, Name: "demo"}))
	// A stop and a start keep the label.
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStartSaved, Name: "demo"}))
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStop, Name: "demo"}))
	if sv, _ := d.saved().Get("demo"); sv.Label != "Customer Portal" {
		t.Fatalf("label lost by a restart: %+v", sv)
	}
	// Renaming to the hostname shows the hostname again.
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpLabel, Name: "demo", Label: "demo"}))
	if sv, _ := d.saved().Get("demo"); sv.Label != "" {
		t.Fatalf("label equal to the hostname was kept: %+v", sv)
	}
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpLabel, Name: "copy", Label: "Renamed"}))
	if _, ok := d.saved().Get("copy"); !ok {
		t.Fatal("a label change moved the definition")
	}
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpRemove, Name: "copy"}))
	refused(t, "rm twice", d.DoAs(1000, helperipc.Request{Op: helperipc.OpRemove, Name: "copy"}))
}

func TestLabelsShowOnlyToTheirOwner(t *testing.T) {
	d, _ := newLife(t)
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStart, Policy: pol, Image: "base"}))
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpLabel, Name: "demo", Label: "Private Work"}))
	box := strings.Replace(pol, `"name":"demo"`, `"name":"box"`, 1)
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpCreate, Policy: box, Image: "base", Label: "Stopped Box"}))
	labels := func(uid int) map[string]string {
		r := must(t, d.DoAs(uid, helperipc.Request{Op: helperipc.OpList, All: true}))
		out := map[string]string{}
		for _, v := range r.VMs {
			out[v.Name] = v.Label
		}
		return out
	}
	if got := labels(1000); got["demo"] != "Private Work" || got["box"] != "Stopped Box" {
		t.Fatalf("owner sees %v", got)
	}
	if got := labels(2000); got["demo"] != "demo" || got["box"] != "box" {
		t.Fatalf("another user sees %v", got)
	}
	if got := labels(0); got["demo"] != "Private Work" {
		t.Fatalf("root sees %v", got)
	}
	refused(t, "another user's label change", d.DoAs(2000, helperipc.Request{Op: helperipc.OpLabel, Name: "box", Label: "Mine"}))
	if r := must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpInfo, Name: "box"})); r.Info == nil || r.Info.Label != "Stopped Box" {
		t.Fatalf("info label: %+v", r.Info)
	}
}

func TestHostnameSuggestion(t *testing.T) {
	d, h := newLife(t)
	h.retained = map[string]bool{"database-2": true}
	db := strings.Replace(pol, `"name":"demo"`, `"name":"database"`, 1)
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpCreate, Policy: db, Image: "base", Label: "Database"}))
	// database is saved and database-2 holds a vault, so the next is -3.
	r := must(t, d.DoAs(2000, helperipc.Request{Op: helperipc.OpHostname, Label: "Database"}))
	if r.Hostname != "database-3" {
		t.Fatalf("suggestion %q", r.Hostname)
	}
	if _, ok := d.saved().Get("database-3"); ok {
		t.Fatal("a suggestion reserved the name")
	}
	if r := must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpHostname, Label: "Production Web Server"})); r.Hostname != "production-web-server" {
		t.Fatalf("suggestion %q", r.Hostname)
	}
	refused(t, "a suggestion for a bad label", d.DoAs(1000, helperipc.Request{Op: helperipc.OpHostname, Label: " padded"}))
	refused(t, "a suggestion with a policy", d.DoAs(1000, helperipc.Request{Op: helperipc.OpHostname, Label: "x", Policy: pol}))
	refused(t, "a label on another op", d.DoAs(1000, helperipc.Request{Op: helperipc.OpStartSaved, Name: "database", Label: "x"}))
	// A clone takes a label and an exact hostname.
	r = must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpClone, Name: "database", NewName: "database-3", Label: "Database"}))
	if len(r.VMs) != 1 || r.VMs[0].Name != "database-3" || r.VMs[0].Label != "Database" {
		t.Fatalf("clone reply: %+v", r.VMs)
	}
	refused(t, "a clone onto kept storage", d.DoAs(1000, helperipc.Request{Op: helperipc.OpClone, Name: "database", NewName: "database-2", Label: "Database"}))
}

// A clone bound to a preview is refused when the source, the copy or its access
// is no longer what the preview showed.
func TestCloneSavesOnlyWhatThePreviewShowed(t *testing.T) {
	d, h := newLife(t)
	h.retained = map[string]bool{"orphan": true}
	key := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHc5eUmd8m1gFg3Y+3ATnNcUVxmEF0KmBTJ4mFL8hp6v box"
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpCreate, Policy: pol, Image: "base", LoginKeys: []string{key}}))
	src, _ := d.saved().Get("demo")
	plan := helperipc.Request{Op: helperipc.OpClonePlan, Name: "demo", NewName: "copy", Label: "Copy", ExpectedDefinition: src.Definition}
	c := must(t, d.DoAs(1000, plan)).ClonePlan
	if c == nil || c.Source != "demo" || c.SourceDefinition != src.Definition || c.Name != "copy" || c.Label != "Copy" || c.Image != "base" ||
		c.LoginKeys != 1 || c.RulesDiffer || nameOf(c.Policy) != "copy" || c.Base == "" {
		t.Fatalf("%+v", c)
	}
	if _, ok := d.saved().Get("copy"); ok {
		t.Fatal("the preview saved the copy")
	}
	refused(t, "another user's preview", d.DoAs(2000, plan))
	onto := plan
	onto.NewName = "orphan"
	refused(t, "a preview onto kept storage", d.DoAs(1000, onto))

	do := plan
	do.Op, do.ApplyBase = helperipc.OpClone, c.Base
	for what, change := range map[string]func(*helperipc.Request){
		"another hostname":   func(r *helperipc.Request) { r.NewName = "copy-2" },
		"another label":      func(r *helperipc.Request) { r.Label = "Other" },
		"another image":      func(r *helperipc.Request) { r.Image = "other-img" },
		"another definition": func(r *helperipc.Request) { r.ExpectedDefinition = "X" },
	} {
		r := do
		change(&r)
		refused(t, what, d.DoAs(1000, r))
	}
	changed := src
	changed.Policy = strings.Replace(pol, `"network":{}`, `"network":{"egress":[{"host":"example.org","ports":[443],"access":"full"}]}`, 1)
	if changed.Policy == src.Policy {
		t.Fatal("the policy of the test did not change")
	}
	if err := d.saved().Put(changed); err != nil {
		t.Fatal(err)
	}
	refused(t, "another policy", d.DoAs(1000, do))
	if err := d.saved().Put(src); err != nil {
		t.Fatal(err)
	}
	if now, _ := d.saved().Get("demo"); now.Definition != src.Definition {
		t.Fatalf("the definition of the test changed: %+v", now)
	}
	must(t, d.DoAs(1000, do))
	if v, ok := d.saved().Get("copy"); !ok || v.Label != "Copy" || len(v.LoginKeys) != 1 {
		t.Fatalf("%+v", v)
	}
	// The same request again finds the hostname in use and makes no second copy.
	refused(t, "a second request", d.DoAs(1000, do))
	if n := len(d.saved().List()); n != 2 {
		t.Fatalf("%d saved VMs", n)
	}
}

func TestCreateSavesWithoutStarting(t *testing.T) {
	d, h := newLife(t)
	h.retained = map[string]bool{"orphan": true}
	box := strings.Replace(pol, `"name":"demo"`, `"name":"box"`, 1)
	key := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHc5eUmd8m1gFg3Y+3ATnNcUVxmEF0KmBTJ4mFL8hp6v box"
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpCreate, Policy: box, Image: "base", LoginKeys: []string{key}}))
	sv, ok := d.saved().Get("box")
	if !ok || sv.Image != "base" || sv.Owner != 1000 || sv.Instance != "" || sv.Forget || nameOf(sv.Policy) != "box" || len(sv.LoginKeys) != 1 {
		t.Fatalf("create: %+v", sv)
	}
	if _, running := d.VMs.ByName("box"); running {
		t.Fatal("create started the VM")
	}
	for _, op := range h.ops {
		if strings.HasPrefix(op, helperipc.OpStart+" ") {
			t.Fatalf("create asked the helper to start: %v", h.ops)
		}
	}
	refused(t, "create onto a saved name", d.DoAs(1000, helperipc.Request{Op: helperipc.OpCreate, Policy: box, Image: "base"}))
	refused(t, "create onto retained storage", d.DoAs(1000, helperipc.Request{Op: helperipc.OpCreate, Policy: strings.Replace(pol, `"name":"demo"`, `"name":"orphan"`, 1), Image: "base"}))
	refused(t, "create without an image", d.DoAs(1000, helperipc.Request{Op: helperipc.OpCreate, Policy: pol}))
	refused(t, "create with a bad image name", d.DoAs(1000, helperipc.Request{Op: helperipc.OpCreate, Policy: pol, Image: "../x"}))
	refused(t, "create with a bad policy", d.DoAs(1000, helperipc.Request{Op: helperipc.OpCreate, Policy: `{"version":1}`, Image: "base"}))
	refused(t, "create with start fields", d.DoAs(1000, helperipc.Request{Op: helperipc.OpCreate, Policy: pol, Image: "base", Forget: true}))
	refused(t, "create with kept storage", d.DoAs(1000, helperipc.Request{Op: helperipc.OpCreate, Policy: pol, Image: "base", ReuseVault: true}))
	refused(t, "a helper-only field", d.DoAs(1000, helperipc.Request{Op: helperipc.OpStart, Policy: pol, Image: "base", Reattach: helperipc.ReattachVault}))
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStart, Policy: pol, Image: "base"}))
	refused(t, "create onto a running VM", d.DoAs(1000, helperipc.Request{Op: helperipc.OpCreate, Policy: pol, Image: "base"}))
	// The created VM starts by name and stays its owner's.
	refused(t, "another user's start of a created VM", d.DoAs(2000, helperipc.Request{Op: helperipc.OpStartSaved, Name: "box"}))
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStartSaved, Name: "box"}))
	if v, ok := d.VMs.ByName("box"); !ok || v.Owner != 1000 {
		t.Fatalf("created VM after start: %+v", v)
	}
}

func TestRecreatingVMRequiresExplicitVaultReuse(t *testing.T) {
	d, h := newLife(t)
	h.retained = map[string]bool{"demo": true}
	req := helperipc.Request{Op: helperipc.OpStart, Image: "base", Policy: strings.Replace(pol, `"memory_mib":64`, `"memory_mib":64,"vault_mib":16`, 1)}
	refused(t, "attaching retained data without consent", d.DoAs(1000, req))
	if _, saved := d.saved().Get("demo"); saved {
		t.Fatal("refused start saved the definition")
	}
	req.ReuseVault = true
	both := req
	both.ReuseDisk = true
	refused(t, "reusing a vault and a disk at once", d.DoAs(1000, both))
	forget := req
	forget.Forget = true
	refused(t, "kept storage on a VM forgotten on stop", d.DoAs(1000, forget))
	disk := req
	disk.ReuseVault, disk.ReuseDisk = false, true
	refused(t, "reusing a disk that is not there", d.DoAs(1000, disk))
	req.Label = "Old Notes"
	r := must(t, d.DoAs(1000, req))
	if h.started.Reattach != helperipc.ReattachVault || h.started.RequireNewVault {
		t.Fatalf("the helper was not told to attach the kept vault: %+v", h.started)
	}
	if sv, _ := d.saved().Get("demo"); sv.Label != "Old Notes" || len(r.VMs) != 1 || r.VMs[0].Label != "Old Notes" {
		t.Fatalf("label of a started VM: %+v %+v", sv, r.VMs)
	}
	refused(t, "reusing the vault of a VM that is saved again", d.DoAs(1000, req))
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStop, Name: "demo"}))
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStartSaved, Name: "demo"}))
	// Reuse names storage that exists: it never makes a hostname free.
	other := req
	other.Policy = polNamed("fresh")
	refused(t, "reusing a vault that is not there", d.DoAs(1000, other))
	if _, saved := d.saved().Get("fresh"); saved {
		t.Fatal("refused reuse saved the definition")
	}
}

func TestReuseDiskAttachesOnlyAKeptDisk(t *testing.T) {
	d, h := newLife(t)
	h.disks = map[string]bool{"demo": true}
	refused(t, "a new VM over a kept disk", d.DoAs(1000, helperipc.Request{Op: helperipc.OpStart, Policy: pol, Image: "base"}))
	refused(t, "-reuse-disk through another op", d.DoAs(1000, helperipc.Request{Op: helperipc.OpCreate, Policy: pol, Image: "base", ReuseDisk: true}))
	refused(t, "-reuse-vault for a policy without a vault", d.DoAs(1000, helperipc.Request{Op: helperipc.OpStart, Policy: pol, Image: "base", ReuseVault: true}))
	refused(t, "a bad label", d.DoAs(1000, helperipc.Request{Op: helperipc.OpStart, Policy: pol, Image: "base", ReuseDisk: true, Label: " padded"}))
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStart, Policy: pol, Image: "base", ReuseDisk: true}))
	if h.started.Reattach != helperipc.ReattachDisk {
		t.Fatalf("the helper was not told to attach the kept disk: %+v", h.started)
	}
	if _, saved := d.saved().Get("demo"); !saved {
		t.Fatal("a VM that reuses a disk was not saved")
	}
}

func TestRunRmForgetsOnStop(t *testing.T) {
	d, h := newLife(t)
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStart, Policy: pol, Image: "base", Forget: true}))
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStop, Name: "demo"}))
	if _, ok := d.saved().Get("demo"); ok {
		t.Fatal("-rm VM still saved after stop")
	}
	// One that exits by itself is forgotten by the watcher.
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStart, Policy: polNamed("other"), Image: "base", Forget: true}))
	h.exit("other")
	stop := make(chan struct{})
	go d.Watch(5*time.Millisecond, stop)
	defer close(stop)
	for i := 0; i < 200; i++ {
		if _, ok := d.saved().Get("other"); !ok {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("-rm VM that exited is still saved")
}

func TestApplyToStoppedSavedVM(t *testing.T) {
	d, _ := newLife(t)
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStart, Policy: pol, Image: "base"}))
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStop, Name: "demo"}))
	bigger := strings.Replace(pol, `"memory_mib":64`, `"memory_mib":128`, 1)
	r := must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpApply, Policy: bigger}))
	if r.Apply == nil || r.Apply.Live || !strings.Contains(r.Log, "takes effect at the next start") {
		t.Fatalf("apply: %q %+v", r.Log, r.Apply)
	}
	if sv, _ := d.saved().Get("demo"); sv.Policy != bigger {
		t.Fatal("saved policy not replaced")
	}
}

func TestSavedSurvivesRestart(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	s, err := OpenSaved(dir, log)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Put(SavedVM{Name: "demo", Image: "base", Policy: pol, Owner: 1000}); err != nil {
		t.Fatal(err)
	}
	if err := s.Put(SavedVM{Name: "demo", Image: "../etc", Policy: pol, Owner: 1000}); err == nil {
		t.Fatal("bad image name saved")
	}
	if err := s.Put(SavedVM{Name: "other", Image: "base", Policy: pol, Owner: 1000}); err == nil {
		t.Fatal("policy named differently saved")
	}
	// Junk in the directory is skipped, not trusted.
	os.WriteFile(filepath.Join(dir, "evil.json"), []byte(`{"name":"evil","image":"base","policy":"{}","owner":0}`), 0o600)
	os.WriteFile(filepath.Join(dir, "x.json"), []byte(`{"name":"demo","image":"base","policy":"","owner":0}`), 0o600)
	s2, err := OpenSaved(dir, log)
	if err != nil {
		t.Fatal(err)
	}
	if l := s2.List(); len(l) != 1 || l[0].Name != "demo" || l[0].Owner != 1000 || l[0].Policy != pol {
		t.Fatalf("reloaded: %+v", l)
	}
	if fi, _ := os.Stat(filepath.Join(dir, "demo.json")); fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode())
	}
	if err := s2.Delete("demo"); err != nil {
		t.Fatal(err)
	}
	if s3, _ := OpenSaved(dir, log); len(s3.List()) != 0 {
		t.Fatal("deleted VM came back")
	}
	os.Chmod(dir, 0o777)
	if _, err := OpenSaved(dir, log); err == nil {
		t.Fatal("world-writable state directory accepted")
	}
}

func TestRenamePolicyKeepsEverythingElse(t *testing.T) {
	out, err := renamePolicy(pol, "copy")
	if err != nil {
		t.Fatal(err)
	}
	a, _ := policy.Parse([]byte(pol))
	b, _ := policy.Parse([]byte(out))
	b.Name = a.Name
	if !strings.Contains(out, `"copy"`) || a.Resources != b.Resources || a.GPU.Mode != b.GPU.Mode {
		t.Fatalf("renamed: %s", out)
	}
	if _, err := renamePolicy(pol, "Bad Name"); err == nil {
		t.Fatal("bad name accepted")
	}
}

// A start from a policy is always a new VM. It never replaces a saved
// definition, whatever the policy says: changing one is policy apply.
func TestStartNeverReplacesASavedDefinition(t *testing.T) {
	d, _ := newLife(t)
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStart, Policy: pol, Image: "base"}))
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStop, Name: "demo"}))
	bigger := strings.Replace(pol, `"memory_mib":64`, `"memory_mib":128`, 1)
	r := d.DoAs(1000, helperipc.Request{Op: helperipc.OpStart, Policy: bigger, Image: "base"})
	if r.Error == "" || !strings.Contains(r.Error, "scuro start @demo") {
		t.Fatalf("a start over a saved definition: %+v", r)
	}
	refused(t, "a start plan over a saved definition", d.DoAs(1000, helperipc.Request{Op: helperipc.OpStartPlan, Policy: bigger, Image: "base"}))
	if sv, ok := d.saved().Get("demo"); !ok || sv.Policy != pol {
		t.Fatalf("the saved definition changed: %+v", sv)
	}
	if v, ok := d.VMs.ByName("demo"); ok {
		t.Fatalf("something started: %+v", v)
	}
}

func TestApplyToStoppedSavedVMReportsTypedResult(t *testing.T) {
	d, _ := newLife(t)
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStart, Policy: pol, Image: "base"}))
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStop, Name: "demo"}))
	capped := strings.Replace(pol, `"network":{}`, `"network":{"bandwidth":{"up_mbit":5}}`, 1)
	r := must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpApply, Policy: capped}))
	if r.Apply == nil || r.Apply.Live || len(r.Apply.Changes) == 0 || !strings.HasPrefix(r.Apply.Hash, "sha256:") {
		t.Fatalf("apply result: %+v", r.Apply)
	}
	r = must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpApply, Policy: capped}))
	if r.Apply == nil || len(r.Apply.Changes) != 0 {
		t.Fatalf("repeat: %+v", r.Apply)
	}
}

// nameOf returns the name in a policy document, or "".
func nameOf(text string) string {
	p, err := policy.Parse([]byte(text))
	if err != nil {
		return ""
	}
	return p.Name
}

func TestFailedStopRestoresOnlyConfirmedLiveRoute(t *testing.T) {
	for _, same := range []bool{true, false} {
		d, h := newLife(t)
		must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStart, Policy: pol, Image: "base"}))
		original, _ := d.VMs.ByName("demo")
		d.Helper = helperFunc(func(req helperipc.Request) (*helperipc.Response, error) {
			switch req.Op {
			case helperipc.OpStop:
				if req.ExpectedInstance != original.Instance {
					t.Fatal("helper stop was not bound to the routed VM")
				}
				if !same {
					h.exit("demo")
				}
				return nil, errors.New("lost helper reply")
			default:
				return h.Do(req)
			}
		})
		if res := d.DoAs(1000, helperipc.Request{Op: helperipc.OpStop, Name: "demo", Force: true}); res.Error == "" {
			t.Fatal("failed stop reported success")
		}
		got, routed := d.VMs.ByName("demo")
		if routed != same || (same && got != original) {
			t.Fatalf("route after stop failure = %v, %v", got, routed)
		}
	}
}

func TestOpenSavedFinishesAnEarlierVersionsRename(t *testing.T) {
	d, _ := newLife(t)
	dir := t.TempDir()
	s, err := OpenSaved(dir, d.Log)
	if err != nil {
		t.Fatal(err)
	}
	old := SavedVM{Name: "demo", Owner: 1000, Image: "base", Policy: pol}
	if err := s.Put(old); err != nil {
		t.Fatal(err)
	}
	next := old
	next.Name = "renamed"
	next.Policy, err = renamePolicy(old.Policy, next.Name)
	if err != nil {
		t.Fatal(err)
	}
	// Model a crash after the durable intent and removal of the source.
	if err := writeSavedFile(dir, "demo.rename", next); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, "demo.json")); err != nil {
		t.Fatal(err)
	}
	s, err = OpenSaved(dir, d.Log)
	if err != nil {
		t.Fatal(err)
	}
	got := s.List()
	if len(got) != 1 || got[0].Name != next.Name || got[0].Owner != old.Owner {
		t.Fatalf("renamed VM not recovered: %+v", got)
	}
}

// A dry run reports the change of a running VM and of a stopped one, and keeps both as they were.
func TestApplyDryRunChangesNothing(t *testing.T) {
	d, _ := newLife(t)
	revalidated := 0
	d.Revalidate = func() int { revalidated++; return 0 }
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStart, Policy: pol, Image: "base"}))
	wider := strings.Replace(pol, `"network":{}`, `"network":{"egress":[{"host":"example.com","ports":[443],"access":"full"}]}`, 1)
	r := must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpApply, Policy: wider, DryRun: true}))
	if r.Apply == nil || !r.Apply.Live || len(r.Apply.Changes) != 1 || !strings.HasPrefix(r.Apply.Changes[0], "+ ") {
		t.Fatalf("live dry run: %+v", r.Apply)
	}
	if v, _ := d.VMs.ByName("demo"); len(v.Pol().Network.Egress) != 0 || revalidated != 0 {
		t.Fatalf("a dry run changed the live rules: %+v, revalidated %d", v.Pol().Network, revalidated)
	}
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStop, Name: "demo"}))
	r = must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpApply, Policy: wider, DryRun: true}))
	if r.Apply == nil || r.Apply.Live || len(r.Apply.Changes) == 0 {
		t.Fatalf("stopped dry run: %+v", r.Apply)
	}
	if sv, _ := d.saved().Get("demo"); sv.Policy != pol {
		t.Fatal("a dry run replaced the saved policy")
	}
}

// A boot, a label or a removal prepared for one saved definition never acts on
// another saved since under the same hostname: not with other settings,
// and not with the very same ones. Neither had booted, so both have an
// empty instance.
func TestDefinitionBindsBootAndRemoval(t *testing.T) {
	for _, same := range []bool{false, true} {
		d, _ := newLife(t)
		box := strings.Replace(pol, `"name":"demo"`, `"name":"box"`, 1)
		again := box
		if !same {
			again = strings.Replace(box, `"memory_mib":64`, `"memory_mib":128`, 1)
		}
		first := must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpCreate, Policy: box, Image: "base", Label: "Box"})).VMs[0].Definition
		if first == "" {
			t.Fatal("create returned no definition")
		}
		must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpRemove, Name: "box"}))
		second := must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpCreate, Policy: again, Image: "base", Label: "Box"})).VMs[0].Definition
		if second == "" || second == first {
			t.Fatalf("the new definition has identity %q, the old one %q", second, first)
		}
		refused(t, "a boot prepared for the removed definition", d.DoAs(1000, helperipc.Request{Op: helperipc.OpStartSaved, Name: "box", ExpectedDefinition: first}))
		if _, running := d.VMs.ByName("box"); running {
			t.Fatal("the replacement started")
		}
		plan := helperipc.Request{Op: helperipc.OpStartPlan, Name: "box", ExpectedDefinition: first}
		if r := d.DoAs(1000, plan); !strings.Contains(r.Error, "replaced by another definition") {
			t.Fatalf("a plan for the removed definition: %q", r.Error)
		}
		if r := d.DoAs(2000, plan); r.Error == "" || strings.Contains(r.Error, "replaced") {
			t.Fatalf("another user learns that the definition changed: %q", r.Error)
		}
		plan.ExpectedDefinition = second
		if r := d.DoAs(1000, plan); strings.Contains(r.Error, "definition") || strings.Contains(r.Error, "control fields") {
			t.Fatalf("a plan for the reviewed definition: %q", r.Error)
		}
		refused(t, "a label for the removed definition", d.DoAs(1000, helperipc.Request{Op: helperipc.OpLabel, Name: "box", Label: "Old Box", ExpectedDefinition: first}))
		if sv, _ := d.saved().Get("box"); sv.Label != "Box" {
			t.Fatalf("the replacement has the label %q", sv.Label)
		}
		refused(t, "a removal reviewed for the removed definition", d.DoAs(1000, helperipc.Request{Op: helperipc.OpRemove, Name: "box", ExpectedDefinition: first}))
		if sv, ok := d.saved().Get("box"); !ok || sv.Definition != second {
			t.Fatalf("the replacement was removed: %+v", sv)
		}
		refused(t, "a definition on another operation", d.DoAs(1000, helperipc.Request{Op: helperipc.OpStop, Name: "box", ExpectedDefinition: second}))
		// The list shows the identity, and it lasts through a label change
		// and a start.
		must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpLabel, Name: "box", Label: "Box Two", ExpectedDefinition: second}))
		r := must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStartSaved, Name: "box", ExpectedDefinition: second}))
		if len(r.VMs) != 1 || r.VMs[0].Definition != second {
			t.Fatalf("boot reply: %+v", r.VMs)
		}
		list := must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpList, All: true}))
		if len(list.VMs) != 1 || list.VMs[0].Definition != second {
			t.Fatalf("list: %+v", list.VMs)
		}
		if other := must(t, d.DoAs(2000, helperipc.Request{Op: helperipc.OpList, All: true})); len(other.VMs) == 1 && other.VMs[0].Definition != "" {
			t.Fatalf("another user sees the identity: %+v", other.VMs)
		}
		must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStop, Name: "box"}))
		must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpRemove, Name: "box", ExpectedDefinition: second}))
	}
}

// A definition keeps its identity across daemon restarts, and one saved
// before identities existed gets one when it loads.
func TestDefinitionSurvivesRestart(t *testing.T) {
	dir := t.TempDir()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	s, err := OpenSaved(dir, log)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Put(SavedVM{Name: "demo", Image: "base", Policy: pol, Owner: 1000}); err != nil {
		t.Fatal(err)
	}
	first, _ := s.Get("demo")
	old := SavedVM{Name: "old", Image: "base", Policy: polNamed("old"), Owner: 1000}
	if err := writeSavedFile(dir, "old.json", old); err != nil {
		t.Fatal(err)
	}
	s, err = OpenSaved(dir, log)
	if err != nil {
		t.Fatal(err)
	}
	again, _ := s.Get("demo")
	loaded, _ := s.Get("old")
	if first.Definition == "" || again.Definition != first.Definition || loaded.Definition == "" {
		t.Fatalf("after a restart: %q %q %q", first.Definition, again.Definition, loaded.Definition)
	}
	if s, err = OpenSaved(dir, log); err != nil {
		t.Fatal(err)
	}
	if v, _ := s.Get("old"); v.Definition != loaded.Definition {
		t.Fatalf("the identity given on load was not kept: %q %q", v.Definition, loaded.Definition)
	}
}

// Another user sees that a VM runs, and not which ports its policy opens to
// this host.
func TestRunningRowsHideHostPorts(t *testing.T) {
	d, h := newLife(t)
	open := strings.Replace(pol, `"network":{}`, `"network":{"listen":[{"port":2222,"from":["host"]}]}`, 1)
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStart, Policy: open, Image: "base"}))
	check := func(what string, uid int, shown bool) {
		t.Helper()
		for _, all := range []bool{false, true} {
			r := must(t, d.DoAs(uid, helperipc.Request{Op: helperipc.OpList, All: all}))
			if len(r.VMs) != 1 || r.VMs[0].Name != "demo" || r.VMs[0].State != helperipc.StateRunning {
				t.Fatalf("%s: %+v", what, r.VMs)
			}
			if got := slices.Equal(r.VMs[0].HostPorts, []int{2222}); got != shown || !shown && r.VMs[0].HostPorts != nil {
				t.Errorf("%s, all %v: host ports %v", what, all, r.VMs[0].HostPorts)
			}
			text, err := json.Marshal(r.VMs[0])
			if err != nil || strings.Contains(string(text), "host_ports") != shown {
				t.Errorf("%s, all %v: %s %v", what, all, text, err)
			}
		}
	}
	check("owner", 1000, true)
	check("root", 0, true)
	check("another user", 2000, false)
	d.NoOwners = true
	check("without owners", 2000, true)
	d.NoOwners = false
	v := h.vms["demo"]
	v.OwnerUID = nil
	h.vms["demo"] = v
	check("unknown owner", 2000, false)
	check("unknown owner, as root", 0, true)
}

// Another user sees that a stopped VM exists, and not which definition and
// boot it is or what its saved policy opens.
func TestStoppedRowsHideSavedDetails(t *testing.T) {
	d, h := newLife(t)
	box := strings.Replace(pol, `"name":"demo"`, `"name":"box"`, 1)
	p, err := policy.Parse([]byte(box))
	if err != nil {
		t.Fatal(err)
	}
	p.Network.Listen = append(p.Network.Listen, policy.Listen{Port: 2222, From: []string{policy.PeerHost}})
	text, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpCreate, Policy: string(text), Image: "base", Label: "Box"}))
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStartSaved, Name: "box"}))
	h.exit("box")
	row := func(uid int) helperipc.VMInfo {
		t.Helper()
		r := must(t, d.DoAs(uid, helperipc.Request{Op: helperipc.OpList, All: true}))
		if len(r.VMs) != 1 || r.VMs[0].State != helperipc.StateStopped {
			t.Fatalf("list as %d: %+v", uid, r.VMs)
		}
		return r.VMs[0]
	}
	for _, uid := range []int{1000, 0} {
		if v := row(uid); v.Label != "Box" || v.Definition == "" || v.LastInstance == "" || !slices.Contains(v.HostPorts, 2222) {
			t.Errorf("as %d: %+v", uid, v)
		}
	}
	mine := row(1000)
	want := helperipc.VMInfo{Name: "box", Label: "box", Image: "base", Owner: mine.Owner, State: helperipc.StateStopped}
	if v := row(2000); !reflect.DeepEqual(v, want) {
		t.Errorf("another user sees %+v", v)
	}
	d.NoOwners = true
	if v := row(2000); v.Definition != mine.Definition {
		t.Errorf("without owners: %+v", v)
	}
}
