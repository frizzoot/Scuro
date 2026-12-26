package dashboard

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"scuro/internal/app"
	"scuro/internal/helperipc"
	"scuro/internal/policy"
)

// newVMDaemon answers the requests of a New VM save as a daemon would, and
// records them. Hostnames in refuse are refused when saved; join makes the
// saved VM's policy unreadable to a project, so joining fails.
type newVMDaemon struct {
	t        *testing.T
	ops      []string
	saved    map[string]string // hostname: policy text
	refuse   string
	noJoin   bool
	bootFail string
}

func (d *newVMDaemon) be(req helperipc.Request) (*helperipc.Response, error) {
	d.ops = append(d.ops, req.Op)
	name := ""
	if req.Policy != "" {
		p, err := policy.Parse([]byte(req.Policy))
		if err != nil {
			d.t.Fatal(err)
		}
		name = p.Name
	}
	switch req.Op {
	case helperipc.OpCreate, helperipc.OpStart:
		if name == d.refuse {
			return &helperipc.Response{Error: "a VM with the hostname " + name + " exists"}, nil
		}
		if d.saved == nil {
			d.saved = map[string]string{}
		}
		d.saved[name] = req.Policy
		vm := helperipc.VMInfo{Name: name, Definition: "def-" + name, Label: req.Label}
		if req.Op == helperipc.OpStart {
			vm.Instance, vm.CID = "i-1", 5
		}
		return &helperipc.Response{VMs: []helperipc.VMInfo{vm}}, nil
	case helperipc.OpStartSaved:
		if d.bootFail != "" {
			return &helperipc.Response{Error: d.bootFail}, nil
		}
		if req.ExpectedDefinition != "def-"+req.Name {
			return &helperipc.Response{Error: "the saved VM was replaced by another definition"}, nil
		}
		return &helperipc.Response{VMs: []helperipc.VMInfo{{Name: req.Name, Definition: req.ExpectedDefinition, Instance: "i-1", CID: 5}}}, nil
	case helperipc.OpPolicies:
		if d.noJoin {
			return &helperipc.Response{Error: "the saved VMs cannot be read"}, nil
		}
		var out []helperipc.VMPolicy
		for n, text := range d.saved {
			out = append(out, helperipc.VMPolicy{Name: n, Text: text})
		}
		return &helperipc.Response{Policies: out}, nil
	case helperipc.OpList:
		return &helperipc.Response{}, nil
	}
	d.t.Fatalf("unexpected request %s", req.Op)
	return nil, nil
}

func newVMAction(t *testing.T, name string, start bool) app.DashAction {
	t.Helper()
	text := strings.ReplaceAll(polBase, `"web"`, `"`+name+`"`)
	op := opNewVM
	if start {
		op = opNewVMStart
	}
	return app.DashAction{Local: true, Req: helperipc.Request{Op: op, Policy: text, Image: "base", Label: name}, Done: "Started " + name}
}

// Save and Start saves, joins the project, then starts the saved
// definition, as scuro create does. A failure to join starts nothing.
func TestNewVMSavesJoinsThenStarts(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	path, err := app.CreateEmptyProject("lab")
	if err != nil {
		t.Fatal(err)
	}
	d := &newVMDaemon{t: t}
	a := newVMAction(t, "box", true)
	a.Project = path
	r := runNewVM(d.be, a)
	if r.err != nil || r.resp.Error != "" || r.act.Req.Op != helperipc.OpStart || len(r.resp.VMs) != 1 || r.resp.VMs[0].Instance == "" {
		t.Fatalf("result: %+v %v", r.resp, r.err)
	}
	if i, j := slices.Index(d.ops, helperipc.OpCreate), slices.Index(d.ops, helperipc.OpStartSaved); i < 0 || j < i || slices.Contains(d.ops, helperipc.OpStart) {
		t.Fatalf("order: %v", d.ops)
	}
	if !app.ReadProject(path, d.be).IsVMMember("box") {
		t.Fatal("not in the project")
	}
	// The project refuses the VM after the save: it stays saved and stopped.
	d = &newVMDaemon{t: t, noJoin: true}
	a = newVMAction(t, "late", true)
	a.Project = path
	r = runNewVM(d.be, a)
	if r.err == nil || !strings.Contains(r.err.Error(), "saved without a project") || !strings.Contains(r.err.Error(), "It was not started") ||
		slices.Contains(d.ops, helperipc.OpStartSaved) || d.saved["late"] == "" {
		t.Fatalf("join failure: %v ops %v", r.err, d.ops)
	}
	// A start the daemon refuses leaves the VM saved, and says so.
	d = &newVMDaemon{t: t, bootFail: "the host has too little memory"}
	r = runNewVM(d.be, newVMAction(t, "small", true))
	if r.err == nil || !strings.Contains(r.err.Error(), "Saved small, stopped. The start failed: the host has too little memory") || r.act.Req.Op != helperipc.OpCreate {
		t.Fatalf("refused start: %v", r.err)
	}
	// Save alone sends no start.
	d = &newVMDaemon{t: t}
	r = runNewVM(d.be, newVMAction(t, "quiet", false))
	if r.err != nil || r.act.Req.Op != helperipc.OpCreate || slices.Contains(d.ops, helperipc.OpStartSaved) {
		t.Fatalf("save: %v %v", r.err, d.ops)
	}
	// A kept vault is attached by a start that also saves.
	d = &newVMDaemon{t: t}
	a = newVMAction(t, "kept", true)
	a.Req.ReuseVault = true
	r = runNewVM(d.be, a)
	if r.err != nil || r.act.Req.Op != helperipc.OpStart || !slices.Equal(d.ops, []string{helperipc.OpStart}) {
		t.Fatalf("reuse vault: %v %v", r.err, d.ops)
	}
}

// The policy file is written once the VM is saved. A refused save writes
// no file, so a second try is not blocked by it; a file that cannot be
// written is reported on its own.
func TestNewVMExportsAfterTheSave(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	dir := t.TempDir()
	t.Setenv("SCURO_POLICY_PATH", dir)
	d := &newVMDaemon{t: t, refuse: "box"}
	a := newVMAction(t, "box", true)
	a.Argv = []string{"box.json", a.Req.Policy, dir}
	r := runNewVM(d.be, a)
	if r.resp.Error == "" {
		t.Fatal("the save was not refused")
	}
	if _, err := os.Stat(filepath.Join(dir, "box.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a refused save left a file: %v", err)
	}
	d.refuse = ""
	if r = runNewVM(d.be, a); r.err != nil || len(r.projectIssues) != 0 {
		t.Fatalf("second try: %v %v", r.err, r.projectIssues)
	}
	if _, err := os.Stat(filepath.Join(dir, "box.json")); err != nil {
		t.Fatal(err)
	}
	// The file exists now: the next VM is saved and started, and the file
	// problem is named.
	b := newVMAction(t, "box2", true)
	b.Argv = []string{"box.json", b.Req.Policy, dir}
	r = runNewVM(d.be, b)
	if r.err != nil || r.act.Req.Op != helperipc.OpStart || len(r.projectIssues) != 1 || !strings.Contains(r.projectIssues[0], "The policy file was not written") {
		t.Fatalf("export failure: %v %v", r.err, r.projectIssues)
	}
}

// Tab never throws away a half-filled New VM form.
func TestTabKeepsNewVMForm(t *testing.T) {
	m := newVMModel(t, "abc")
	press(m, "\t")
	if m.mode != modeLaunch {
		t.Fatalf("Tab left the form: mode %v", m.mode)
	}
}
