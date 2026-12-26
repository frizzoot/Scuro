package cli

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"scuro/internal/app"
	"scuro/internal/helperipc"
	"scuro/internal/policy"
)

// savedVMsFake answers as Scuro would for saved VMs: it lists their policies and
// counts the changes applied to them.
type savedVMsFake struct {
	pols    map[string]string
	applies int
	onApply func()
}

func (f *savedVMsFake) be(req helperipc.Request) (*helperipc.Response, error) {
	switch req.Op {
	case helperipc.OpPolicies:
		var out []helperipc.VMPolicy
		for name, text := range f.pols {
			out = append(out, helperipc.VMPolicy{Name: name, Text: text, Base: "base-" + name})
		}
		return &helperipc.Response{Policies: out}, nil
	case helperipc.OpApply:
		if req.DryRun {
			return &helperipc.Response{Apply: &helperipc.ApplyResult{Live: true}}, nil
		}
		f.applies++
		if f.onApply != nil {
			f.onApply()
		}
		return &helperipc.Response{Apply: &helperipc.ApplyResult{Live: true}}, nil
	}
	return nil, fmt.Errorf("unexpected operation %s", req.Op)
}

// snapshot is the text of each file, to show that a refused change left
// them as they were.
func snapshot(t *testing.T, files ...string) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, f := range files {
		out[f] = readProjectFile(t, f)
	}
	return out
}

func sameFiles(t *testing.T, before map[string]string) {
	t.Helper()
	for f, text := range before {
		if readProjectFile(t, f) != text {
			t.Fatalf("%s changed", f)
		}
	}
}

// emptyNet is a policy for name with an empty network section.
func emptyNet(name string) string {
	return `{"version":1,"name":"` + name + `","image":{"min_tier":"native"},"resources":{"vcpus":1,"memory_mib":512},"gpu":{"mode":"none"},"network":{}}`
}

// A connection that would make the project too large is refused before
// either policy changes.
func TestProjectConnectTooLarge(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Chdir(t.TempDir())
	writeProjectFile(t, "web.json", emptyNet("web"))
	p := &policy.Project{Version: 1, Members: []policy.ProjectMember{{Name: "web", File: "web.json"}, {Name: "db"}}, Routes: []policy.ProjectRoute{}, HostExec: []string{}}
	// Fill the project to just under its size limit.
	for port := 1; ; port++ {
		p.Routes = append(p.Routes, policy.ProjectRoute{From: "web", To: "o", Port: port})
		if _, err := app.ProjectJSON(p); err != nil {
			p.Routes = p.Routes[:len(p.Routes)-1]
			break
		}
	}
	data, err := app.ProjectJSON(p)
	if err != nil {
		t.Fatal(err)
	}
	full := *p
	full.Routes = append(full.Routes[:len(full.Routes):len(full.Routes)], policy.ProjectRoute{From: "web", To: "db", Port: 5432})
	if _, err := app.ProjectJSON(&full); err == nil {
		t.Fatal("the test project has room for one more route")
	}
	writeProjectFile(t, app.ProjectFile, string(data))
	vms := &savedVMsFake{pols: map[string]string{"db": emptyNet("db")}}
	before := snapshot(t, "web.json", app.ProjectFile)
	_, err = app.ConnectMembers(vms.be, ".", "web", "db", 5432, true, app.ProjectRun{})
	if err == nil || !strings.Contains(err.Error(), "would be 655") || !strings.HasSuffix(err.Error(), "the limit is 65536. Nothing was changed") {
		t.Fatal(err)
	}
	if vms.applies != 0 {
		t.Fatalf("%d changes applied to VMs", vms.applies)
	}
	sameFiles(t, before)
}

// A policy file changed by another program while a VM's policy is applied
// is kept, and the error says what was already changed.
func TestProjectConnectKeepsOtherEdit(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Chdir(t.TempDir())
	writeProjectFile(t, "web.json", emptyNet("web"))
	p := &policy.Project{Version: 1, Members: []policy.ProjectMember{{Name: "web", File: "web.json"}, {Name: "db"}}, Routes: []policy.ProjectRoute{}, HostExec: []string{}}
	data, err := app.ProjectJSON(p)
	if err != nil {
		t.Fatal(err)
	}
	writeProjectFile(t, app.ProjectFile, string(data))
	edited := strings.Replace(emptyNet("web"), "512", "1024", 1)
	vms := &savedVMsFake{pols: map[string]string{"db": emptyNet("db")}, onApply: func() {
		if err := os.WriteFile("web.json", []byte(edited), 0600); err != nil {
			t.Error(err)
		}
	}}
	before := snapshot(t, app.ProjectFile)
	_, err = app.ConnectMembers(vms.be, ".", "web", "db", 9001, true, app.ProjectRun{})
	if err == nil || !strings.Contains(err.Error(), "web.json changed") || !strings.Contains(err.Error(), "The policy of db was already changed") {
		t.Fatal(err)
	}
	if text := readProjectFile(t, "web.json"); text != edited {
		t.Fatal(text)
	}
	sameFiles(t, before)
}

// A policy file removed while a VM's policy is applied is not made again.
func TestProjectConnectFileRemoved(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Chdir(t.TempDir())
	writeProjectFile(t, "web.json", emptyNet("web"))
	p := &policy.Project{Version: 1, Members: []policy.ProjectMember{{Name: "web", File: "web.json"}, {Name: "db"}}, Routes: []policy.ProjectRoute{}, HostExec: []string{}}
	data, err := app.ProjectJSON(p)
	if err != nil {
		t.Fatal(err)
	}
	writeProjectFile(t, app.ProjectFile, string(data))
	vms := &savedVMsFake{pols: map[string]string{"db": emptyNet("db")}, onApply: func() { os.Remove("web.json") }}
	_, err = app.ConnectMembers(vms.be, ".", "web", "db", 9001, true, app.ProjectRun{})
	if err == nil || !strings.HasPrefix(err.Error(), "web.json was removed during the edit. The policy of db was already changed") {
		t.Fatal(err)
	}
	if _, err := os.Stat("web.json"); !os.IsNotExist(err) {
		t.Fatal("web.json was made again")
	}
	if names, _ := os.ReadDir("."); len(names) != 1 {
		t.Fatalf("%d files left", len(names))
	}
}
