package router

import (
	"strconv"
	"strings"
	"testing"
	"time"

	"scuro/internal/proto"
)

func TestDenialsAreRecorded(t *testing.T) {
	h := newHarness(t)
	vm := h.vms["agent"]
	h.do(t, "agent", proto.ConnectRequest{Host: "evil.com", Port: 443})
	h.do(t, "agent", proto.ConnectRequest{Host: "rebind.example.org", Port: 443})
	h.do(t, "agent", proto.ConnectRequest{Host: "api.example.com", Port: 443}) // allowed: not recorded
	d := vm.Denials()
	if len(d) != 2 {
		t.Fatalf("got %+v", d)
	}
	if d[0].Kind != "egress" || d[0].Code != proto.CodeDenied {
		t.Fatal(d[0])
	}
	if d[0].Dest != "rebind.example.org:443" || d[0].Reason != "Name resolves to a denied address" {
		t.Fatalf("newest first: %+v", d[0])
	}
	if d[1].Dest != "evil.com:443" || d[1].Reason != "Not allowed by the policy" {
		t.Fatalf("second: %+v", d[1])
	}
}

func TestDenialsAreBounded(t *testing.T) {
	var v VM
	for i := range 3 * maxDenials {
		v.noteRequest("h"+strconv.Itoa(i), 1, RequestLimit, "")
	}
	v.noteRequest(strings.Repeat("é", 500), 1, RequestLimit, strings.Repeat("é", 500))
	d := v.Denials()
	if len(d) != maxDenials {
		t.Fatalf("kept %d", len(d))
	}
	if len(d[0].Dest) > maxDenialText || d[0].Dest == "" {
		t.Fatalf("not clipped: %d bytes", len(d[0].Dest))
	}
	if d[1].Dest != "h"+strconv.Itoa(3*maxDenials-1)+":1" {
		t.Fatalf("order wrong: %q", d[1].Dest)
	}
}

func TestBudgetUseCountsThePeriod(t *testing.T) {
	h := newHarness(t)
	v := h.vms["agent"]
	v.Policy = withNetwork(t, `"byte_budget":{"upload_mib":1,"download_mib":2}`)
	v.charge("", true, 1000)
	v.charge("", false, 3000)
	u := v.BudgetUse()
	if len(u) != 1 || u[0].Key != "" || u[0].Up != 1000 || u[0].Down != 3000 {
		t.Fatalf("got %+v", u)
	}
	// A counter from an earlier period reads as zero.
	v.bwMu.Lock()
	v.budgets[""].window = time.Unix(1, 0)
	v.bwMu.Unlock()
	if u := v.BudgetUse(); len(u) != 0 {
		t.Fatalf("stale counter shown: %+v", u)
	}
}

func TestPeerDiagnosticPreservesGuestBoundary(t *testing.T) {
	h := newHarness(t)
	vm := h.vms["agent"]
	h.do(t, "agent", proto.ConnectRequest{VM: "gpu.lab", Port: 8080})
	rows := vm.Denials()
	if len(rows) != 1 || rows[0].Kind != "peer" || rows[0].Code != "denied" {
		t.Fatal(rows)
	}
	vm.note(target{vm: "gpu.lab", port: 8080, kind: "peer"}, proto.CodeOK, Opened, "")
	if vm.LastStream().Code != "stream_open" || len(vm.Denials()) != 1 {
		t.Fatal("stream establishment obscured a refusal")
	}
}
