package helper

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"scuro/internal/helperipc"
)

// A Raspberry Pi has no memory controller unless its command line asks for it.
// The service must name it, because the kernel says only "invalid argument".
func TestDelegationNamesMissingControllers(t *testing.T) {
	root := t.TempDir()
	own, err := ownCgroup(root)
	if err != nil {
		t.Skip(err)
	}
	if err := os.MkdirAll(own, 0o755); err != nil {
		t.Fatal(err)
	}
	set := func(have string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(own, "cgroup.controllers"), []byte(have), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	set("cpuset cpu io pids\n")
	if _, err := setupDelegation(root); err == nil || !strings.Contains(err.Error(), "limit VMs: memory. See: scuro doctor") {
		t.Fatalf("no memory controller: %v", err)
	}
	if _, err := os.Stat(filepath.Join(own, "helper")); err == nil {
		t.Error("the refused start made a group")
	}
	set("cpuset cpu io memory pids\n")
	if err := os.MkdirAll(filepath.Join(own, "helper"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, file := range []string{"helper/cgroup.procs", "cgroup.subtree_control"} {
		if err := os.WriteFile(filepath.Join(own, file), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if got, err := setupDelegation(root); err != nil || got != own {
		t.Fatalf("%q, %v, want %q", got, err, own)
	}
	if got, _ := os.ReadFile(filepath.Join(own, "cgroup.subtree_control")); string(got) != "+"+strings.Join(helperipc.Controllers, " +") {
		t.Errorf("turned on %q", got)
	}
}
