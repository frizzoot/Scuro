package dashboard

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"scuro/internal/helperipc"
	"scuro/internal/policy"
)

// workerModel lists one policy file, baseline.json, written for web, and
// two VMs: web, running, and worker, stopped.
func workerModel(t *testing.T, text string) (*dashModel, string) {
	t.Helper()
	m := polModel(t, polBase, "", true)
	dir := t.TempDir()
	path := filepath.Join(dir, "baseline.json")
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	m.setPolicies(scanPolicies(dir), nil)
	worker, err := policy.Rename([]byte(polBase), "worker")
	if err != nil {
		t.Fatal(err)
	}
	m.setVMs([]helperipc.VMInfo{
		{Name: "web", Definition: "web-id", Instance: "web-1", State: helperipc.StateRunning},
		{Name: "worker", Label: "Build Worker", Definition: "worker-id", State: helperipc.StateStopped},
	})
	m.polLive = []helperipc.VMPolicy{{Name: "web", Text: polBase, Running: true, Base: "wb"}, {Name: "worker", Text: string(worker), Base: "kb"}}
	return m, path
}

// A file written for web applies to worker: the hostname match is offered
// first and still has to be chosen, the copy carries worker's hostname,
// the review says so, and the file on disk stays the same.
func TestApplyAnotherVMsFile(t *testing.T) {
	m, path := workerModel(t, polBase)
	press(m, "a")
	if m.mode != modeMenu || len(m.menu.items) != 2 || m.menu.sel != 0 || !strings.Contains(m.menu.items[0].note, "Hostname in File") ||
		m.menu.items[1].label != "Build Worker (worker)" || m.menu.items[1].note != "Stopped" {
		t.Fatalf("picker %v %+v sel %d", m.mode, m.menu.items, m.menu.sel)
	}
	pre := press(m, "\x1b[B\r")
	if pre == nil || pre.Req.Name != "worker" || pre.Req.ApplyBase != "kb" || !pre.Req.DryRun {
		t.Fatalf("preview %+v", pre)
	}
	if p, err := policy.Parse([]byte(pre.Req.Policy)); err != nil || p.Name != "worker" || p.Network.Egress[0].Host != "api.example.com" {
		t.Fatalf("copy %v %+v", err, p)
	}
	previewed(m, pre, helperipc.ApplyResult{Changes: []string{"~ policy text, with the same settings"}, Base: "kb"}, "")
	out := strings.Join(strings.Fields(plainRender(m)), " ")
	for _, want := range []string{"VM: Build Worker (worker) · Stopped", "Hostname: web in the file, worker in the copy applied", "Only the text differs from the saved policy", "Save for Next Start"} {
		if !strings.Contains(out, want) {
			t.Errorf("review lacks %q:\n%s", want, out)
		}
	}
	a := press(m, "\x1b[B\r")
	if a == nil || a.Req.Policy != pre.Req.Policy || a.Req.Name != "worker" || a.Req.ApplyBase != "kb" {
		t.Fatalf("apply %+v", a)
	}
	if now, _ := os.ReadFile(path); !bytes.Equal(now, []byte(polBase)) {
		t.Error("the file changed")
	}
}

// The review applies only what it showed: a file edited since, a VM
// replaced since or a late answer to an earlier choice applies nothing.
func TestApplyReviewGoesStale(t *testing.T) {
	m, path := workerModel(t, polBase)
	pre := press(m, "a\x1b[B\r")
	previewed(m, pre, helperipc.ApplyResult{Changes: []string{"+ egress to x:443"}, Base: "kb"}, "")
	plainRender(m)
	os.WriteFile(path, []byte(strings.Replace(polBase, "api.example.com", "evil.example.com", 1)), 0o600)
	if a := press(m, "\x1b[B\r"); a != nil || !strings.Contains(m.status, "changed after the review") {
		t.Fatalf("edited file: %+v %q", a, m.status)
	}
	os.WriteFile(path, []byte(polBase), 0o600)

	pre = press(m, "a\x1b[B\r")
	previewed(m, pre, helperipc.ApplyResult{Changes: []string{"+ egress to x:443"}, Base: "kb"}, "")
	plainRender(m)
	m.setVMs([]helperipc.VMInfo{{Name: "web", Definition: "web-id", Instance: "web-1", State: helperipc.StateRunning},
		{Name: "worker", Definition: "another-id", State: helperipc.StateStopped}})
	if a := press(m, "\x1b[B\r"); a != nil || !strings.Contains(m.status, "replaced after the review") {
		t.Fatalf("replaced VM: %+v %q", a, m.status)
	}

	// The answer to the first preview arrives after a second was asked for.
	m, _ = workerModel(t, polBase)
	first := press(m, "a\x1b[B\r")
	m.busy = ""
	second := press(m, "\x1b\x1b") // back to the file
	if second != nil {
		t.Fatal(second)
	}
	m.busy = ""
	second = press(m, "a\r")
	previewed(m, first, helperipc.ApplyResult{Changes: []string{"+ old"}, Base: "kb"}, "")
	if m.mode == modeMenu && strings.Contains(plainRender(m), "+ old") {
		t.Fatal("a late preview opened a review")
	}
	previewed(m, second, helperipc.ApplyResult{Live: true, Changes: []string{"+ new"}, Base: "wb"}, "")
	if out := plainRender(m); !strings.Contains(out, "+ new") || !strings.Contains(out, "VM: web") {
		t.Fatalf("current preview:\n%s", out)
	}
}

// A file that routes to worker cannot become worker's policy.
func TestApplySelfRouteIsRefused(t *testing.T) {
	routed := strings.Replace(polBase, `"network":{`, `"network":{"routes":[{"to":"worker","port":5432}],`, 1)
	m, _ := workerModel(t, routed)
	if a := press(m, "a\x1b[B\r"); a != nil || !strings.Contains(m.status, "would make worker connect to itself") {
		t.Fatalf("%+v %q", a, m.status)
	}
	// web may take it: worker is then the other end, and unchecked only if
	// worker's own policy does not let web in.
	pre := press(m, "a\r")
	previewed(m, pre, helperipc.ApplyResult{Live: true, Changes: []string{"+ route to worker:5432"}, Base: "wb"}, "")
	out := strings.Join(strings.Fields(plainRender(m)), " ")
	if !strings.Contains(out, "web → worker, port 5432") || !strings.Contains(out, "The VMs at the other ends keep their policies") {
		t.Errorf("routes in the review:\n%s", out)
	}
}

// From Machines, P reads the files again and asks which file to apply to
// the selected VM; the review returns to Machines.
func TestApplyFromMachines(t *testing.T) {
	m, _ := workerModel(t, polBase)
	files, live := m.polFiles, m.polLive
	m.mode = modeList
	for i, v := range m.vms {
		if v.Name == "worker" {
			m.sel = i
		}
	}
	scan := press(m, "P")
	if scan == nil || scan.Req.Op != opPolicyScan {
		t.Fatalf("P: %+v", scan)
	}
	m.result(dashResult{act: *scan, resp: &helperipc.Response{}, pol: files, live: live})
	if m.mode != modeMenu || !strings.Contains(m.menu.title, "Apply which policy file to Build Worker (worker)") || m.menu.items[0].label != "baseline.json" {
		t.Fatalf("file choice: %v %q %+v", m.mode, m.menu.title, m.menu.items)
	}
	pre := press(m, "\r")
	if pre == nil || pre.Req.Name != "worker" {
		t.Fatalf("preview %+v", pre)
	}
	previewed(m, pre, helperipc.ApplyResult{Changes: []string{"+ egress to x:443"}, Base: "kb"}, "")
	plainRender(m)
	if press(m, "\x1b"); m.mode != modeMenu || !strings.Contains(m.menu.title, "Apply which policy file") {
		t.Fatalf("Esc from the review: %v %q", m.mode, m.menu.title)
	}
	if press(m, "\x1b"); m.mode != modeList {
		t.Fatalf("Esc from the file choice: %v", m.mode)
	}
}

// Read-only mode compares a file with a VM and sends nothing.
func TestReadOnlyComparesOnly(t *testing.T) {
	m, _ := workerModel(t, strings.Replace(polBase, "api.example.com", "other.example.com", 1))
	m.readOnly = true
	press(m, "a")
	if m.mode != modeMenu || !strings.Contains(m.menu.title, "Compare baseline.json with which VM") {
		t.Fatalf("%v %q", m.mode, m.menu.title)
	}
	if a := press(m, "\r"); a != nil {
		t.Fatalf("read-only sent %+v", a)
	}
	out := strings.Join(strings.Fields(plainRender(m)), " ")
	if !strings.Contains(out, "Comparison only") || !strings.Contains(out, "other.example.com") || len(m.menu.items) != 1 {
		t.Fatalf("comparison:\n%s", out)
	}
}

// After the editor, the status says whether the file changed.
func TestPolicyEditSaysWhetherTheFileChanged(t *testing.T) {
	m := polModel(t, polBase, "", true)
	a := press(m, "e")
	if a == nil {
		t.Fatal("no edit")
	}
	m.busy = ""
	m.result(dashResult{act: *a, resp: &helperipc.Response{Log: "unchanged"}})
	if m.status != "No changes to web.json" {
		t.Errorf("unchanged: %q", m.status)
	}
	m.busy = ""
	m.result(dashResult{act: *a, resp: &helperipc.Response{}})
	if m.status != "Saved web.json" {
		t.Errorf("changed: %q", m.status)
	}
}

func TestApplyFilePartialSave(t *testing.T) {
	for _, saveFailed := range []bool{false, true} {
		live := strings.Replace(polBase, "api.example.com", "old.example.com", 1)
		m := polModel(t, polBase, live, true)
		m.allVMs = []helperipc.VMInfo{{Name: "web", Definition: "orig", State: helperipc.StateRunning}}
		m.homeIndex = homeModel(t).homeIndex
		m.polLive[0].Base = "preview"
		pre := press(m, "\ra\r")
		if pre == nil || !pre.Req.DryRun {
			t.Fatal("no preview")
		}
		previewed(m, pre, helperipc.ApplyResult{Live: true, Changes: []string{"changed"}, Base: "preview"}, "")
		plainRender(m)
		a := press(m, "\x1b[B\r")
		if a == nil {
			t.Fatal("no apply")
		}
		m.busy = ""
		m.result(dashResult{act: *a, resp: &helperipc.Response{Apply: &helperipc.ApplyResult{Live: true, Changes: []string{"changed"}, SaveFailed: saveFailed}}})
		r := m.msgs[len(m.msgs)-1]
		t.Logf("saveFailed=%t, result=%s, vm=%q, projects=%v, text=%q", saveFailed, r.result, r.vm, r.projects, r.text)
		if r.vm != "web" || len(r.projects) != 2 {
			t.Error("apply missing target and scope")
		}
		if saveFailed && r.result != resPartial {
			t.Error("live change misclassified")
		}
		if !saveFailed && r.result != resCompleted {
			t.Errorf("result %s", r.result)
		}
		if saveFailed {
			// The live rules are the file's now; the saved ones are not.
			m.setPolicies(m.polFiles, []helperipc.VMPolicy{{Name: "web", Text: polBase, Running: true, Base: "new"}})
			pre = press(m, "a\r")
			if pre == nil {
				t.Fatalf("no preview for the retry: %q", m.status)
			}
			previewed(m, pre, helperipc.ApplyResult{Live: true, SavedDiffers: true, Base: "new"}, "")
			out := strings.Join(strings.Fields(plainRender(m)), " ")
			for _, want := range []string{"Earlier result: Partial", "Its saved policy for the next start differs", "Save for Next Start"} {
				if !strings.Contains(out, want) {
					t.Errorf("retry review lacks %q:\n%s", want, out)
				}
			}
			a = press(m, "\x1b[B\r")
			if a == nil || a.Req.Policy != pre.Req.Policy || a.Req.ApplyBase != "new" || a.Req.DryRun {
				t.Fatalf("cannot retry saving live policy: %+v %q", a, m.status)
			}
			m.busy = ""
			m.result(dashResult{act: *a, resp: &helperipc.Response{Apply: &helperipc.ApplyResult{Live: true}}})
			if m.status != "Saved the rules in force for the next start of web" || len(m.polPending) != 0 {
				t.Errorf("retry: %q pending %v", m.status, m.polPending)
			}
		}
	}
}

func TestApplyFileChooseVM(t *testing.T) {
	m := polModel(t, polBase, "", true)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "baseline.json"), []byte(polBase), 0600); err != nil {
		t.Fatal(err)
	}
	m.setPolicies(scanPolicies(dir), nil)
	m.allVMs = []helperipc.VMInfo{{Name: "worker", Definition: "worker-id", State: helperipc.StateStopped}}
	alt, err := policy.Rename([]byte(polBase), "worker")
	if err != nil {
		t.Fatal(err)
	}
	m.polLive = []helperipc.VMPolicy{{Name: "worker", Text: string(alt), Base: "b"}}
	t.Log(plainScreen(m))
	press(m, "\ra")
	t.Log(m.status)
	if m.mode != modeMenu {
		t.Error("cannot choose worker")
	}
}
