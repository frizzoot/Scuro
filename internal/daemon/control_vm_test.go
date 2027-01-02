package daemon

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"scuro/internal/helperipc"
	"scuro/internal/proto"
)

func changeVMNetwork(d *Daemon, uid int, name, instance string, block bool) helperipc.Response {
	action := helperipc.ControlNetworkRestore
	if block {
		action = helperipc.ControlNetworkBlock
	}
	return d.DoAs(uid, helperipc.Request{Op: helperipc.OpControl, ControlAction: action, Name: name, ExpectedInstance: instance})
}

func startNamed(t *testing.T, d *Daemon, uid int, name string) string {
	t.Helper()
	return must(t, d.DoAs(uid, helperipc.Request{Op: helperipc.OpStart, Policy: polNamed(name), Image: "base"})).VMs[0].Instance
}

func blocksOf(t *testing.T, d *Daemon, uid int, name string) []string {
	t.Helper()
	for _, v := range must(t, d.DoAs(uid, helperipc.Request{Op: helperipc.OpList})).VMs {
		if v.Name == name {
			return v.NetworkBlocks
		}
	}
	t.Fatalf("no VM %s", name)
	return nil
}

func TestVMNetworkBlockBelongsToOneBoot(t *testing.T) {
	d, h := newControlLife(t)
	cuts := 0
	d.CutTraffic = func() int { cuts++; return 0 }
	web, db := startNamed(t, d, 1000, "web"), startNamed(t, d, 1000, "db")
	other := startNamed(t, d, 2000, "other")
	d.NoOwners = true // this insecure option must not broaden control scope
	refused(t, "the VM of another user", changeVMNetwork(d, 1000, "other", "", true))
	d.NoOwners = false
	refused(t, "a VM that does not run", changeVMNetwork(d, 1000, "none", "", true))
	refused(t, "another boot", changeVMNetwork(d, 1000, "web", "OLD", true))
	if cuts != 0 || d.Controls.VMBlocked(web) || d.Controls.VMBlocked(other) {
		t.Fatal("a refused request changed something")
	}
	r := must(t, changeVMNetwork(d, 1000, "web", web, true))
	if cuts != 1 || !d.Controls.VMBlocked(web) || d.Controls.VMBlocked(db) || d.Controls.TrafficBlocked(1000) {
		t.Fatalf("cuts %d: the block is not for web alone", cuts)
	}
	if r.Control == nil || len(r.Control.VM) != 1 || r.Control.VM[0].Name != "web" || !r.Control.VM[0].NetworkBlocked || r.Control.VM[0].NetworkByRoot || r.Control.TrafficBlocked {
		t.Fatalf("reply %+v", r.Control)
	}
	if got := blocksOf(t, d, 1000, "web"); !slices.Equal(got, []string{"vm"}) {
		t.Errorf("list %v", got)
	}
	if got := append(blocksOf(t, d, 2000, "web"), blocksOf(t, d, 1000, "db")...); got != nil {
		t.Errorf("shown to another user or for another VM: %v", got)
	}
	// The block of the user is separate, and the end of one leaves the other.
	must(t, changeControl(d, 1000, false, helperipc.ControlNetworkBlock))
	if got := blocksOf(t, d, 0, "web"); !slices.Equal(got, []string{"user", "vm"}) {
		t.Errorf("list %v", got)
	}
	must(t, changeControl(d, 1000, false, helperipc.ControlNetworkRestore))
	if !d.Controls.VMBlocked(web) {
		t.Fatal("the end of the other block ended this one")
	}
	// Pause and resume keep it.
	must(t, changeControl(d, 1000, false, helperipc.ControlVMsPause))
	must(t, changeControl(d, 1000, false, helperipc.ControlVMsResume))
	if !d.Controls.VMBlocked(web) || h.vms["web"].State != helperipc.StateRunning {
		t.Fatal("a pause ended the block")
	}
	// A restart of the service keeps it while the boot runs.
	d2 := &Daemon{Helper: d.Helper, VMs: NewRegistry(), Log: d.Log, Controls: OpenControls(filepath.Dir(d.Controls.dir))}
	d2.ReconcileControls()
	if !d2.Controls.VMBlocked(web) {
		t.Fatal("the restart of the service lost the block")
	}
	// Another boot with the same name does not take it over, and the record goes.
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStop, Name: "web", Force: true}))
	refused(t, "restore of a stopped VM", changeVMNetwork(d, 1000, "web", "", false))
	next := must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStartSaved, Name: "web"})).VMs[0].Instance
	if next == web || d.Controls.VMBlocked(next) {
		t.Fatal("the next boot took over the block")
	}
	d2.ReconcileControls()
	if s, _ := OpenControls(filepath.Dir(d.Controls.dir)).snapshot(); len(s.Blocks) != 0 {
		t.Errorf("the record of an ended boot stays: %v", s.Blocks)
	}
}

func TestVMNetworkBlockByRoot(t *testing.T) {
	d, _ := newControlLife(t)
	web := startNamed(t, d, 1000, "web")
	must(t, changeVMNetwork(d, 0, "web", web, true))
	must(t, changeVMNetwork(d, 1000, "web", web, true)) // does not take it over
	r := changeVMNetwork(d, 1000, "web", web, false)
	if !strings.Contains(r.Error, "Only root can restore it") || !d.Controls.VMBlocked(web) || r.Control == nil || !r.Control.VM[0].NetworkByRoot {
		t.Fatalf("a user ended the block of root: %+v", r)
	}
	must(t, changeVMNetwork(d, 0, "web", web, false))
	if d.Controls.VMBlocked(web) {
		t.Fatal("root could not end the block")
	}
}

// A request for one VM must never act on all VMs: a daemon that does not know it
// refuses the extra fields, as this one does for every action without a VM.
func TestVMNetworkBlockRequestShape(t *testing.T) {
	for name, tt := range map[string]struct {
		req helperipc.Request
		ok  bool
	}{
		"block":           {helperipc.Request{Op: helperipc.OpControl, ControlAction: helperipc.ControlNetworkBlock, Name: "web", ExpectedInstance: "x"}, true},
		"whole host":      {helperipc.Request{Op: helperipc.OpControl, ControlAction: helperipc.ControlNetworkBlock, Name: "web", All: true}, false},
		"pause":           {helperipc.Request{Op: helperipc.OpControl, ControlAction: helperipc.ControlVMsPause, Name: "web"}, false},
		"instance alone":  {helperipc.Request{Op: helperipc.OpControl, ControlAction: helperipc.ControlNetworkBlock, ExpectedInstance: "x"}, false},
		"status":          {helperipc.Request{Op: helperipc.OpControlStatus, Name: "web"}, false},
		"all VMs of user": {helperipc.Request{Op: helperipc.OpControl, ControlAction: helperipc.ControlNetworkBlock}, true},
	} {
		if controlShape(tt.req) != tt.ok {
			t.Errorf("%s: accepted %v", name, !tt.ok)
		}
	}
}

func TestVMNetworkBlockFailures(t *testing.T) {
	d, h := newControlLife(t)
	web := startNamed(t, d, 1000, "web")
	// The VM stops while the block is set.
	d.CutTraffic = func() int { h.exit("web"); return 0 }
	if r := changeVMNetwork(d, 1000, "web", web, true); !strings.Contains(r.Error, "stopped or restarted before the block") {
		t.Errorf("a VM that stopped: %+v", r)
	}
	d.CutTraffic = nil
	// The helper does not answer after a restart of the service: the block stays.
	db := startNamed(t, d, 1000, "db")
	must(t, changeVMNetwork(d, 1000, "db", db, true))
	d2 := &Daemon{Helper: deadHelper{}, VMs: NewRegistry(), Log: d.Log, Controls: OpenControls(filepath.Dir(d.Controls.dir))}
	d2.ReconcileControls()
	if !d2.Controls.VMBlocked(db) {
		t.Error("a block that could not be checked was removed")
	}
	refused(t, "a change without the helper", changeVMNetwork(d2, 1000, "db", db, false))
	// A failed write keeps the restriction, and says so.
	if err := os.RemoveAll(d.Controls.dir); err != nil {
		t.Fatal(err)
	}
	r := changeVMNetwork(d, 1000, "db", db, false)
	if !strings.Contains(r.Error, "They stay active") || !d.Controls.VMBlocked(db) {
		t.Errorf("a failed write ended the block: %+v", r)
	}
	// Damaged records fail closed.
	for name, data := range map[string]string{
		"key":  `{"version":1,"holds":{},"targets":{},"blocks":{"a":{"name":"web","instance":"b"}}}`,
		"name": `{"version":1,"holds":{},"targets":{},"blocks":{"a":{"name":"../web","instance":"a"}}}`,
	} {
		c := OpenControls(t.TempDir())
		if err := os.WriteFile(filepath.Join(c.dir, "state.json"), []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
		if c = OpenControls(filepath.Dir(c.dir)); !c.TrafficBlocked(1000) || c.changeable() == nil {
			t.Errorf("%s: a damaged record failed open", name)
		}
	}
}

type deadHelper struct{}

func (deadHelper) Do(helperipc.Request) (*helperipc.Response, error) {
	return nil, errors.New("the helper does not answer")
}

// A reboot from inside the VM gives a new boot without the block, so a blocked
// VM cannot ask for one, and the block ends a reboot that was asked for before.
func TestVMNetworkBlockRefusesAGuestReboot(t *testing.T) {
	d, h := newControlLife(t)
	web := startNamed(t, d, 1000, "web")
	if err := d.queueGuestRestart("web", 1000, web); err != nil {
		t.Fatal(err)
	}
	must(t, changeVMNetwork(d, 1000, "web", web, true))
	h.exit("web")
	if done, err := d.guestRestartStep("web", 1000, web); done || err == nil {
		t.Fatal("the reboot from before the block started a VM without the block")
	}
	db := startNamed(t, d, 1000, "db")
	must(t, changeVMNetwork(d, 1000, "db", db, true))
	if err := d.GuestRestart("db", 1000, db); err == nil || !strings.Contains(err.Error(), "network of db is blocked") {
		t.Errorf("reboot of a blocked VM: %v", err)
	}
	must(t, changeVMNetwork(d, 1000, "db", db, false))
	if err := d.queueGuestRestart("db", 1000, db); err != nil {
		t.Errorf("after the block: %v", err)
	}
}

// Only a login on a port of SSH reaches the router during the block.
func TestForwardDuringVMNetworkBlock(t *testing.T) {
	d, _ := newControlLife(t)
	web := startNamed(t, d, 1000, "web")
	must(t, changeVMNetwork(d, 1000, "web", web, true))
	var got []bool
	d.Forward = func(c net.Conn, name, instance string, port int, probe, login bool, reply func(string) error) {
		got = append(got, login)
		reply(proto.CodeOK)
	}
	ask := func(req helperipc.Request) string {
		a, b := net.Pipe()
		defer a.Close()
		go func() { defer b.Close(); d.forward(b, 1000, req) }()
		var r helperipc.Response
		if err := proto.ReadMax(a, TypeResponse, &r, helperipc.MaxFrame); err != nil {
			t.Fatal(err)
		}
		return r.Error
	}
	for _, req := range []helperipc.Request{
		{Op: helperipc.OpForward, Name: "web", Port: 22},
		{Op: helperipc.OpForwardCheck, Name: "web", Port: 22},
		{Op: helperipc.OpForwardBound, Name: "web", Port: 22, ExpectedInstance: web},
	} {
		if e := ask(req); !strings.Contains(e, "the network of web is blocked") {
			t.Errorf("%s: %q", req.Op, e)
		}
	}
	for _, req := range []helperipc.Request{
		{Op: helperipc.OpForwardLogin, Name: "web", Port: 8080, ExpectedInstance: web},
		{Op: helperipc.OpForwardLogin, Name: "web", Port: 22},
		{Op: helperipc.OpForwardLogin, Name: "web", Port: 22, ExpectedInstance: "OLD"},
	} {
		if e := ask(req); e == "" {
			t.Errorf("accepted %+v", req)
		}
	}
	must(t, changeControl(d, 1000, false, helperipc.ControlNetworkBlock))
	if e := ask(helperipc.Request{Op: helperipc.OpForwardLogin, Name: "web", Port: 22, ExpectedInstance: web}); !strings.Contains(e, "blocked for all VMs") {
		t.Errorf("login during the block of all VMs: %q", e)
	}
	must(t, changeControl(d, 1000, false, helperipc.ControlNetworkRestore))
	if len(got) != 0 {
		t.Fatalf("refused forwards reached the router: %v", got)
	}
	if e := ask(helperipc.Request{Op: helperipc.OpForwardLogin, Name: "web", Port: 22, ExpectedInstance: web}); e != "" || len(got) != 1 || !got[0] {
		t.Errorf("login: %q %v", e, got)
	}
}
