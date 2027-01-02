package dashboard

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"scuro/internal/app"
	"scuro/internal/helperipc"
	"scuro/internal/policy"
)

func typeText(m *dashModel, s string) *app.DashAction {
	for _, r := range s {
		press(m, string(r))
	}
	return press(m, "\r")
}

func TestNewPolicy(t *testing.T) {
	m := polModel(t, polBase, "", false)
	press(m, "n")
	if m.mode != modeText || !strings.Contains(plainRender(m), "File name of the new policy (also its hostname):") {
		t.Fatalf("name prompt: mode %v", m.mode)
	}
	typeText(m, "web.json") // taken by the existing file
	if m.mode != modePolicies || !m.statusE || !strings.Contains(m.status, "A file named web.json exists") {
		t.Fatalf("taken: mode %v %q", m.mode, m.status)
	}
	press(m, "n")
	typeText(m, "Bad Name")
	if !m.statusE || !strings.Contains(m.status, "A file name has letters") {
		t.Fatalf("invalid: %q", m.status)
	}
	press(m, "n")
	typeText(m, "Upper")
	if !m.statusE || !strings.Contains(m.status, "is the hostname in the file") {
		t.Fatalf("not a hostname: %q", m.status)
	}
	press(m, "n")
	typeText(m, "scratchpad")
	if m.mode != modeMenu || !strings.Contains(plainRender(m), "Web Read-Only") {
		t.Fatalf("menu: mode %v", m.mode)
	}
	press(m, "j") // Web read-only
	a := press(m, "\r")
	if a == nil || a.Req.Op != opPolicyWrite || a.Argv[0] != "scratchpad.json" || !a.Local {
		t.Fatalf("write action %+v", a)
	}
	p, err := policy.Parse([]byte(a.Argv[1]))
	if err != nil || p.Name != "scratchpad" || len(p.Network.Egress) != 1 || p.Network.Egress[0].Host != "*" {
		t.Fatalf("content: %v %+v", err, p)
	}
	// Debian's software sources, download only.
	m = polModel(t, polBase, "", false)
	press(m, "n")
	typeText(m, "apt-box")
	press(m, "j")
	press(m, "j")
	a = press(m, "\r")
	if a == nil {
		t.Fatal("debian preset wrote nothing")
	}
	if p, err := policy.Parse([]byte(a.Argv[1])); err != nil || len(p.Network.Egress) != 2 || p.Network.Egress[0].Host != "deb.debian.org" || p.Network.Egress[0].Access != policy.AccessReadOnly {
		t.Fatalf("debian: %v %+v", err, p)
	}
	// Named hosts ask for hosts, and an empty answer is reported.
	m = polModel(t, polBase, "", false)
	press(m, "n")
	typeText(m, "api")
	press(m, "j")
	press(m, "j")
	press(m, "j")
	if press(m, "\r"); m.mode != modeText {
		t.Fatalf("hosts prompt: %v", m.mode)
	}
	a = typeText(m, "api.example.com:443")
	if a == nil || !strings.Contains(a.Argv[1], "api.example.com") || !strings.Contains(a.Argv[1], `"read_only"`) {
		t.Fatalf("named read-only %+v", a)
	}
	m = polModel(t, polBase, "", false)
	press(m, "n")
	typeText(m, "api")
	for range 4 {
		press(m, "j")
	}
	press(m, "\r")
	if a = typeText(m, "api.example.com:443"); a == nil || !strings.Contains(a.Argv[1], `"access": "full"`) {
		t.Fatalf("named full %+v", a)
	}
	m = polModel(t, polBase, "", false)
	press(m, "n")
	typeText(m, "api")
	press(m, "j")
	press(m, "j")
	press(m, "j")
	press(m, "\r")
	if a := typeText(m, ""); a != nil || !m.statusE {
		t.Fatalf("no hosts: %+v %q", a, m.status)
	}
	// Esc cancels; read-only never asks.
	m = polModel(t, polBase, "", false)
	press(m, "n")
	press(m, "\x1b")
	if m.mode != modePolicies {
		t.Fatalf("Esc: %v", m.mode)
	}
	m.readOnly = true
	if press(m, "n"); m.mode != modePolicies {
		t.Fatal("read-only")
	}
}

// A copy is the same bytes under a new file name, the hostname in it
// included, in the source's directory first. Only a file of the same name in
// that directory is in the way.
func TestCopyPolicy(t *testing.T) {
	m := polModel(t, polBase, "", false)
	press(m, "c")
	a := typeText(m, "web-strict")
	if a == nil || a.Req.Op != opPolicyWrite || a.Argv[0] != "web-strict.json" || a.Argv[1] != polBase || a.Argv[2] != filepath.Dir(m.polFiles[0].Path) {
		t.Fatalf("copy %+v", a)
	}
	m.busy = ""
	m.result(dashResult{act: *a, resp: &helperipc.Response{Log: "/x/policies/web-strict.json"}})
	if m.status != "Copied web.json to /x/policies/web-strict.json" {
		t.Errorf("status %q", m.status)
	}
	// From the file's page; a taken name and an invalid file are refused.
	m = polModel(t, polBase, "", false)
	press(m, "\r")
	press(m, "c")
	if m.mode != modeText || m.text.back != modePolicy {
		t.Fatalf("page prompt: %v", m.mode)
	}
	if a := typeText(m, "web"); a != nil || m.mode != modePolicy || !m.statusE {
		t.Fatalf("taken: %+v %v", a, m.mode)
	}
	m = polModel(t, `{"version":1}`, "", false)
	if press(m, "c"); m.mode == modeText || !m.statusE {
		t.Fatal("invalid file copied")
	}
}

func TestWritingPolicyFiles(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("SCURO_POLICY_PATH", filepath.Join(dir, "new", "policies"))
	path, err := runPolicyWrite([]string{"a.json", polBase, ""})
	if err != nil || path != filepath.Join(dir, "new", "policies", "a.json") {
		t.Fatalf("write: %q %v", path, err)
	}
	if b, _ := os.ReadFile(path); string(b) != polBase {
		t.Error("content differs")
	}
	if _, err := runPolicyWrite([]string{"a.json", "other", ""}); err == nil {
		t.Error("an existing file was replaced")
	}
	if b, _ := os.ReadFile(path); string(b) != polBase {
		t.Error("the existing file changed")
	}
	// The source directory is tried first.
	other := filepath.Join(dir, "src")
	if p, err := runPolicyWrite([]string{"b.json", polBase, other}); err != nil || filepath.Dir(p) != other {
		t.Errorf("preferred dir: %q %v", p, err)
	}
	for _, bad := range []string{"../x.json", "x.txt", "a/b.json"} {
		if _, err := runPolicyWrite([]string{bad, "x", ""}); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	// After a write the new file is selected.
	m := polModel(t, polBase, "", false)
	m.busy = "x"
	next := m.result(dashResult{act: app.DashAction{Req: helperipc.Request{Op: opPolicyWrite}, Done: "Created api"}, resp: &helperipc.Response{Log: "/x/api.json"}})
	if next == nil || next.Req.Op != opPolicyScan || m.polWant != "/x/api.json" || m.mode != modePolicies {
		t.Fatalf("after write: %+v want %q", next, m.polWant)
	}
}
