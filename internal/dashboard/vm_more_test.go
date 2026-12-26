package dashboard

import (
	"strings"
	"testing"

	"scuro/internal/helperipc"
	"scuro/internal/tpm"
)

func TestCloneAndEditLabel(t *testing.T) {
	m := testModel()
	if a := press(m, "c"); a != nil || m.mode != modeText {
		t.Fatalf("clone asks for a label first: %v %v", a, m.mode)
	}
	if a := typeText(m, strings.Repeat("x", 129)); a != nil || !m.statusE {
		t.Fatalf("invalid label: %v %q", a, m.status)
	}
	press(m, "c")
	scan := typeText(m, "Web Copy")
	if scan == nil || scan.Req.Op != opProjectChoices {
		t.Fatalf("expected project picker, got %+v", scan)
	}
	// With no projects, the clone starts at once. The daemon picks the
	// hostname from the label when the copy is saved.
	a := m.result(dashResult{act: *scan})
	if a == nil || a.Req.Op != helperipc.OpClone || a.Req.Name != "web" || a.Req.Label != "Web Copy" || a.Req.NewName != "" {
		t.Fatalf("clone: %+v", a)
	}
	be := func(req helperipc.Request) (*helperipc.Response, error) {
		if req.Op != helperipc.OpHostname || req.Label != "Web Copy" {
			t.Fatalf("unexpected request %+v", req)
		}
		return &helperipc.Response{Hostname: "web-copy"}, nil
	}
	if err := cloneHostname(be, a); err != nil || a.Req.NewName != "web-copy" || !strings.Contains(a.Done, "web-copy") {
		t.Fatalf("hostname: %v %+v", err, a)
	}
	// Edit Label works in any state and starts from the current label.
	m = testModel()
	m.vms[0].Definition = "d1"
	press(m, "R")
	if m.mode != modeText || string(m.text.buf) != "web" {
		t.Fatalf("edit label: %v %q", m.mode, string(m.text.buf))
	}
	m.text.buf = nil
	if a := typeText(m, "Customer Portal"); a == nil || a.Req.Op != helperipc.OpLabel || a.Req.Name != "web" || a.Req.Label != "Customer Portal" || a.Req.ExpectedDefinition != "d1" {
		t.Fatalf("edit label: %+v", a)
	}
	// Read-only: neither asks.
	m = testModel()
	m.readOnly = true
	if press(m, "c"); m.mode != modeList || !m.statusE {
		t.Fatal("read-only clone asked")
	}
	m.busy, m.status, m.statusE = "", "", false
	if press(m, "R"); m.mode != modeList || !m.statusE {
		t.Fatal("read-only label edit asked")
	}
}

func TestAttestVerdict(t *testing.T) {
	events := []tpm.Event{{Name: "cmdline", Value: "x"}, {Name: "start", Value: "y"}}
	okImg := func(string) (string, string, error) { return "", "", nil }
	if msg, ok := attestVerdict("web", nil, "base", okImg); ok || msg == "" {
		t.Error("no result must fail")
	}
	if msg, ok := attestVerdict("web", &helperipc.Attestation{Problem: "bad signature"}, "base", okImg); ok || !strings.Contains(msg, "bad signature") {
		t.Errorf("unverified: %q", msg)
	}
	// A quote that verifies but whose image cannot be compared is a failure,
	// not an "ok" about a check that was not made.
	if msg, ok := attestVerdict("web", &helperipc.Attestation{Verified: true, Events: events}, "", okImg); ok {
		t.Errorf("no image: %q", msg)
	}
	_ = okImg
}

func TestAttestKeyChecksState(t *testing.T) {
	m := testModel()
	if a := press(m, "t"); a != nil || !strings.Contains(m.status, "no measured boot") {
		t.Fatalf("no TPM: %v %q", a, m.status)
	}
	m.vms[0].TPM = "measured"
	m.busy = ""
	a := press(m, "t")
	if a == nil || a.Req.Op != opAttest || !a.Local {
		t.Fatalf("attest: %+v", a)
	}
	m.readOnly, m.busy = true, ""
	if a := press(m, "t"); a != nil || !m.statusE {
		t.Error("attest must not run in read-only mode")
	}
}
