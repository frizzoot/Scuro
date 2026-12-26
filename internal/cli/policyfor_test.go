package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"scuro/internal/helperipc"
	"scuro/internal/policy"
)

func TestPolicyApplyTarget(t *testing.T) {
	path := filepath.Join("..", "..", "images", "debian", "policy.json")
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	path = filepath.Join(t.TempDir(), "baseline.json")
	if err = os.WriteFile(path, before, 0600); err != nil {
		t.Fatal(err)
	}
	var requests []helperipc.Request
	scriptedDaemon(t, func(r helperipc.Request) helperipc.Response {
		requests = append(requests, r)
		return helperipc.Response{Apply: &helperipc.ApplyResult{Changes: []string{"+ rule"}, Base: "worker-base"}}
	})
	var out, errs bytes.Buffer
	rc := policyApplyCmd([]string{"-y", "@worker", path}, &out, &errs)
	if rc != 0 {
		t.Fatalf("explicit target refused: %s", errs.String())
	}
	if len(requests) != 2 || !requests[0].DryRun || requests[1].DryRun || requests[1].ApplyBase != "worker-base" || requests[0].Policy != requests[1].Policy {
		t.Fatal("expected bound preview and apply of identical bytes")
	}
	for _, r := range requests {
		if r.Op != helperipc.OpApply {
			t.Fatal(r.Op)
		}
		p, err := policy.Parse([]byte(r.Policy))
		if err != nil || p.Name != "worker" {
			t.Fatal("wrong target")
		}
	}
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(before, after) {
		t.Error("original policy changed")
	}
}
