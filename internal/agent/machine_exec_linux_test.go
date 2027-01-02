package agent

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"scuro/internal/proto"
	"scuro/internal/workload"
)

func TestMachineExecUsesSignedWorkloadProfile(t *testing.T) {
	defer execCtx.Store(nil)
	for _, machine := range []bool{false, true} {
		w := &workload.File{UID: 1000, GID: 1000, Argv: []string{"/bin/sh"}}
		if machine {
			w.Root, w.UID, w.GID = workload.RootVault, 0, 0
		}
		setExecContext(w, "/", nil)
		s, err := buildExecSpec(execCtx.Load(), &proto.ExecRequest{Kind: "run", Argv: []string{"/bin/sh"},
			Env: []string{"SCURO_ROOT=vault"}})
		if err != nil {
			t.Fatal(err)
		}
		if s.machine != machine || s.uid != w.UID || s.gid != w.GID {
			t.Fatalf("request changed execution profile: %+v", s)
		}
		if machine && (envValue(s.env, "HOME") != "/root" || !strings.Contains(envValue(s.env, "PATH"), "/usr/sbin")) {
			t.Fatalf("machine administration environment: %v", s.env)
		}
	}
	for _, s := range []execSpec{{uid: 0, gid: 0}, {machine: true, uid: 1000, gid: 1000}} {
		if _, err := spawnProcess(s); err == nil {
			t.Fatal("inconsistent profile/identity accepted")
		}
	}
}

func TestMachineFileHelperSurvivesUnreachableOriginalPath(t *testing.T) {
	const marker = "SCURO_TEST_UNLINKED_AGENT"
	if os.Getenv(marker) == "reexec" {
		return
	}
	if os.Getenv(marker) == "unlink" {
		self, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(self); err != nil {
			t.Fatal(err)
		}
		for _, kind := range []string{proto.ExecPut, proto.ExecGet} {
			s, err := buildExecSpec(&execContext{machine: true}, &proto.ExecRequest{Kind: kind, Path: "/tmp/file"})
			if err != nil {
				t.Fatal(err)
			}
			// The test executable substitutes for the agent's __file dispatch.
			// Exercise the actual selected executable after losing its pathname.
			cmd := exec.Command(s.argv[0], "-test.run=^TestMachineFileHelperSurvivesUnreachableOriginalPath$")
			cmd.Env = append(os.Environ(), marker+"=reexec")
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("%s helper: %v\n%s", kind, err, out)
			}
		}
		return
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	copy := filepath.Join(t.TempDir(), "agent")
	if err := os.WriteFile(copy, data, 0o700); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(copy, "-test.run=^TestMachineFileHelperSurvivesUnreachableOriginalPath$")
	cmd.Env = append(os.Environ(), marker+"=unlink")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("detached helper: %v\n%s", err, out)
	}
}

func TestMachineStatsReportRootAsVault(t *testing.T) {
	execCtx.Store(&execContext{machine: true})
	defer execCtx.Store(nil)
	want, _ := filesystemUse("/")
	stats, err := collectStats()
	if err != nil || want == 0 || stats.VaultTotal != want {
		t.Fatalf("machine vault capacity: %+v, root=%d, err=%v", stats, want, err)
	}
}
