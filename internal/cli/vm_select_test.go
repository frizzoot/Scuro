package cli

import (
	"errors"
	"strings"
	"testing"

	"scuro/internal/app"
	"scuro/internal/helperipc"
)

func TestResolveVM(t *testing.T) {
	vms := []helperipc.VMInfo{
		{Name: "web", Label: "Customer Portal"},
		{Name: "database", Label: "Database"},
		{Name: "database-2", Label: "Database"},
		{Name: "api", Label: "web"}, // a label equal to another VM's hostname
		{Name: "old", Label: "old"},
	}
	list := func(req helperipc.Request) (*helperipc.Response, error) {
		if req.Op != helperipc.OpList || !req.All {
			t.Fatalf("unexpected request %+v", req)
		}
		return &helperipc.Response{VMs: vms}, nil
	}
	for arg, want := range map[string]string{
		"Customer Portal": "web",
		"old":             "old",
		"old.scuro":       "old",
		"@database-2":     "database-2",
		"@web":            "web",
		"new-vm":          "new-vm", // unknown, but a hostname: the command says what is wrong
	} {
		m, err := ResolveVM(list, arg)
		if err != nil || m.Name != want {
			t.Errorf("%q: %+v %v, want %s", arg, m, err, want)
		}
	}
	if m, _ := ResolveVM(list, "Customer Portal"); m.Label != "Customer Portal" {
		t.Errorf("label: %+v", m)
	}
	for arg, want := range map[string]string{
		"Database":        "@database, @database-2",
		"web":             "@api, @web",
		"Nobody's VM":     "No VM has the label or hostname",
		"@Not A Host":     "is not valid",
		"customer portal": "No VM has", // labels match exactly, case included
	} {
		if m, err := ResolveVM(list, arg); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %+v %v, want an error with %q", arg, m, err, want)
		}
	}
	// Without the list, only @HOSTNAME goes through: a hostname may also
	// be another VM's label.
	down := func(helperipc.Request) (*helperipc.Response, error) { return nil, errors.New("no daemon") }
	if _, err := ResolveVM(down, "web"); err == nil || !strings.Contains(err.Error(), "not available") {
		t.Errorf("hostname without a list: %v", err)
	}
	if _, err := ResolveVM(down, "Customer Portal"); err == nil || !strings.Contains(err.Error(), "not available") {
		t.Errorf("label without a list: %v", err)
	}
	// @ never asks for the list.
	if m, err := ResolveVM(down, "@web"); err != nil || m.Name != "web" {
		t.Errorf("@ without a list: %+v %v", m, err)
	}
}

func TestResolveOperandFindsTheVMArgument(t *testing.T) {
	old := app.DaemonSocket
	app.DaemonSocket = "/nonexistent/scuro.sock"
	defer func() { app.DaemonSocket = old }()
	for _, c := range []struct{ in, want []string }{
		{[]string{"stop", "-t", "5", "@web"}, []string{"stop", "-t", "5", "web"}},
		{[]string{"stop", "@web"}, []string{"stop", "web"}},
		{[]string{"rm", "-y", "--", "@web"}, []string{"rm", "-y", "--", "web"}},
		{[]string{"stop", "web", "other"}, []string{"stop", "web", "other"}}, // usage error: not looked up
		{[]string{"clone", "-start", "@web", "Web Copy"}, []string{"clone", "-start", "web", "Web Copy"}},
		{[]string{"rename", "-json", "@web", "@not-a-vm"}, []string{"rename", "-json", "web", "@not-a-vm"}},
		{[]string{"ps", "-a"}, []string{"ps", "-a"}},
	} {
		got, ok := resolveOperand(c.in, &strings.Builder{})
		if !ok || strings.Join(got, "|") != strings.Join(c.want, "|") {
			t.Errorf("%q: %q %v, want %q", c.in, got, ok, c.want)
		}
	}
	for _, in := range [][]string{{"start", "Customer Portal"}, {"start", "web"}, {"rm", "-y", "web"}, {"rm", "-y", "--", "web"}} {
		var errb strings.Builder
		if _, ok := resolveOperand(in, &errb); ok || !strings.Contains(errb.String(), "not available") {
			t.Errorf("%q without the daemon: %v %s", in, ok, errb.String())
		}
	}
}

// An ambiguous or failed lookup sends no change, whatever the options:
// -y skips only the question, and "--" only ends the options.
func TestAmbiguousOperandSendsNothing(t *testing.T) {
	vms := []helperipc.VMInfo{{Name: "web", Label: "Primary"}, {Name: "db", Label: "web"}}
	for _, failList := range []bool{false, true} {
		ops := scriptedDaemonLists(t, func(req helperipc.Request) helperipc.Response {
			if req.Op == helperipc.OpList && failList {
				return helperipc.Response{Error: "list failed"}
			}
			return helperipc.Response{VMs: vms}
		}, true)
		for _, args := range [][]string{{"start", "web"}, {"start", "--", "web"}, {"rm", "-y", "web"}, {"rm", "-y", "--", "web"},
			{"rm", "-json", "-y", "web"}, {"stop", "-t", "5", "--", "web"}, {"rename", "--", "web", "New"}, {"clone", "web", "Copy"}} {
			var out, errb strings.Builder
			if rc := run(args, &out, &errb); rc == 0 {
				t.Errorf("%q (list fails %v): rc 0", args, failList)
			}
			for _, op := range ops() {
				if op != helperipc.OpList {
					t.Fatalf("%q (list fails %v) sent %s", args, failList, op)
				}
			}
		}
	}
}
