package cli

import (
	"bytes"
	"strings"
	"testing"

	"scuro/internal/helperipc"
)

func TestCloneDryRun(t *testing.T) {
	policy := `{"version":1,"name":"copy","image":{"min_tier":"native"},"resources":{"vcpus":1,"memory_mib":256},"gpu":{"mode":"none"},"network":{}}`
	plan := helperipc.StartPlan{Name: "copy", Image: "debian"}
	old := false
	scriptedDaemonLists(t, func(req helperipc.Request) helperipc.Response {
		switch {
		case req.Op == helperipc.OpClonePlan && !old:
			return helperipc.Response{ClonePlan: &helperipc.ClonePlan{Source: "web", Name: "copy", Label: "Copy", Image: "debian", Policy: policy, LoginKeys: 2, RulesDiffer: true, Base: "x"}}
		case req.Op == helperipc.OpStartPlan:
			return helperipc.Response{StartPlan: &plan}
		case req.Op == helperipc.OpList:
			return helperipc.Response{VMs: []helperipc.VMInfo{{Name: "web", State: helperipc.StateRunning}}}
		case req.Op == helperipc.OpClone:
			t.Error("a preview made the copy")
		}
		return helperipc.Response{Error: `unknown op "` + req.Op + `"`}
	}, true)
	var out, errb bytes.Buffer
	run := func(args ...string) int {
		out.Reset()
		errb.Reset()
		return cloneCmd(append([]string{"-dry-run", "-hostname", "copy"}, args...), &out, &errb)
	}
	if rc := run("web", "Copy"); rc != 0 || !strings.Contains(out.String(), "2 copied") || !strings.Contains(out.String(), "No memory, vault or disk is copied") ||
		!strings.Contains(errb.String(), "The copy gets the saved ones") {
		t.Fatalf("exit %d\n%s%s", rc, &out, &errb)
	}
	// A host without room is a warning, and an error only for a start at once.
	plan.Capacity.Problems = []string{"no room"}
	if rc := run("web", "Copy"); rc != 0 || !strings.Contains(errb.String(), "No room") {
		t.Fatalf("exit %d\n%s", rc, &errb)
	}
	if rc := run("-start", "web", "Copy"); rc != 1 {
		t.Fatalf("exit %d", rc)
	}
	old = true
	if rc := run("web", "Copy"); rc != 1 || !strings.Contains(errb.String(), "older than this command") {
		t.Fatalf("exit %d\n%s", rc, &errb)
	}
}
