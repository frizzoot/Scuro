package imagework

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
)

func stageRecord(image string) Record {
	return Record{Version: 1, Kind: Stage, Image: image, Phase: "copying"}
}
func createWork(t *testing.T, base string, r Record) *Dir {
	t.Helper()
	d, err := Create(base, r, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	return d
}

func TestImageWorkChild(t *testing.T) {
	if os.Getenv("SCURO_IMAGE_WORK_CHILD") != "1" {
		return
	}
	d, err := Create(os.Getenv("SCURO_IMAGE_WORK_ROOT"), stageRecord("fixture"), false)
	if err != nil {
		t.Fatal(err)
	}
	os.Mkdir(filepath.Join(d.Path, "fixture"), 0o700)
	if err := os.WriteFile(filepath.Join(d.Path, "fixture", "root.raw"), []byte("incomplete"), 0o600); err != nil {
		t.Fatal(err)
	}
	fmt.Println(d.Path)
	io.Copy(io.Discard, os.Stdin)
	runtime.KeepAlive(d)
}

func TestLiveLeaseAndKilledWriter(t *testing.T) {
	base := t.TempDir()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestImageWorkChild$")
	cmd.Env = append(os.Environ(), "SCURO_IMAGE_WORK_CHILD=1", "SCURO_IMAGE_WORK_ROOT="+base)
	input, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer input.Close()
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { cmd.Process.Kill(); cmd.Wait() }()
	scanner := bufio.NewScanner(out)
	if !scanner.Scan() {
		t.Fatal("child did not establish its lease")
	}
	path := scanner.Text()
	rows, err := Recover(base, Stage, "", false, nil)
	if err != nil || len(rows) != 1 || rows[0].State != "active" {
		t.Fatalf("live: %+v %v", rows, err)
	}
	if data, err := os.ReadFile(filepath.Join(path, "fixture", "root.raw")); err != nil || string(data) != "incomplete" {
		t.Fatal("live writer was altered", err)
	}
	if err := cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	cmd.Wait()
	rows, err = Recover(base, Stage, "", false, nil)
	if err != nil || len(rows) != 1 || rows[0].State != "removed" {
		t.Fatalf("abandoned: %+v %v", rows, err)
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatal("abandoned copy remains")
	}
}

func TestCommittingAndForeignWorkAreKept(t *testing.T) {
	base := t.TempDir()
	committing := createWork(t, base, stageRecord("fixture"))
	if err := committing.Committing("sha256:" + strings.Repeat("a", 64)); err != nil {
		t.Fatal(err)
	}
	committing.Close()
	foreign := createWork(t, base, stageRecord("other"))
	foreign.Close()
	rows, err := Recover(base, Stage, "fixture", false, nil)
	if err != nil || len(rows) != 1 || rows[0].State != "retained" || !strings.Contains(rows[0].Reason, "has possibly installed") {
		t.Fatalf("%+v %v", rows, err)
	}
	if _, err := os.Stat(foreign.Path); err != nil {
		t.Fatal("other image's work was removed")
	}
}

func TestUnknownDamagedAndUnsafeWorkIsNeverSwept(t *testing.T) {
	for _, mode := range []string{"missing", "duplicate", "changed valid field", "oversized", "lease link", "directory link", "file", "writable"} {
		t.Run(mode, func(t *testing.T) {
			base := t.TempDir()
			outside := t.TempDir()
			sentinel := filepath.Join(outside, "valuable")
			os.WriteFile(sentinel, []byte("preserve"), 0o600)
			d := createWork(t, base, stageRecord("fixture"))
			d.Close()
			lease := filepath.Join(d.Path, leaseName)
			switch mode {
			case "missing":
				os.Remove(lease)
			case "duplicate":
				data, _ := json.Marshal(d.Record)
				data = append([]byte(`{"version":1,`), data[1:]...)
				os.WriteFile(lease, data, 0o600)
			case "changed valid field":
				data, _ := os.ReadFile(lease)
				var stored diskRecord
				json.Unmarshal(data, &stored)
				stored.Image = "another"
				data, _ = json.Marshal(stored)
				os.WriteFile(lease, data, 0o600)
			case "oversized":
				os.WriteFile(lease, []byte(strings.Repeat("x", maxRecord+1)), 0o600)
			case "lease link":
				os.Remove(lease)
				os.Symlink(sentinel, lease)
			case "directory link":
				os.RemoveAll(d.Path)
				os.Symlink(outside, d.Path)
			case "file":
				os.RemoveAll(d.Path)
				os.WriteFile(d.Path, []byte("unknown"), 0o600)
			case "writable":
				os.Chmod(d.Path, 0o777)
			}
			rows, err := Recover(base, Stage, "", false, nil)
			if err != nil || len(rows) != 1 || rows[0].State != "retained" {
				t.Fatalf("%+v %v", rows, err)
			}
			if b, err := os.ReadFile(sentinel); err != nil || string(b) != "preserve" {
				t.Fatal("followed or removed unrelated data")
			}
			if _, err := os.Lstat(d.Path); err != nil {
				t.Fatal("uncertain work removed")
			}
		})
	}
}

func TestPinNeedsReferenceCheckAndCannotDeleteReplacement(t *testing.T) {
	base := t.TempDir()
	r := Record{Version: 1, Kind: Pin, Image: "fixture", Digest: "sha256:" + strings.Repeat("a", 64), Group: "/sys/fs/cgroup/vm-fixture", Phase: "pinned"}
	d := createWork(t, base, r)
	d.Close()
	rows, err := Recover(base, Pin, "", false, nil)
	if err != nil || rows[0].State != "retained" {
		t.Fatal(rows, err)
	}
	rows, err = Recover(base, Pin, "", false, func(Record) string { return "required by a vault" })
	if err != nil || rows[0].Reason != "required by a vault" {
		t.Fatal(rows, err)
	}
	moved := d.Path + "-moved"
	rows, err = Recover(base, Pin, "", false, func(Record) string {
		if err := os.Rename(d.Path, moved); err != nil {
			t.Fatal(err)
		}
		os.Mkdir(d.Path, 0o700)
		os.WriteFile(filepath.Join(d.Path, "replacement"), []byte("keep"), 0o600)
		return ""
	})
	if err != nil || rows[0].State != "retained" {
		t.Fatal(rows, err)
	}
	if _, err := os.Stat(filepath.Join(d.Path, "replacement")); err != nil {
		t.Fatal("replacement was removed")
	}
}

func TestRecoveryResponseIsBoundedAndCanContinue(t *testing.T) {
	base := t.TempDir()
	for i := 0; i < 33; i++ {
		createWork(t, base, stageRecord("fixture")).Close()
	}
	rows, err := Recover(base, Stage, "", false, nil)
	if err == nil || len(rows) != 32 {
		t.Fatal(len(rows), err)
	}
	next, err := Recover(base, Stage, "", false, nil)
	if err != nil || len(next) != 1 || next[0].State != "removed" {
		t.Fatal(next, err)
	}
}

func TestUnexpectedWorkContentsAreRetained(t *testing.T) {
	base := t.TempDir()
	d := createWork(t, base, stageRecord("fixture"))
	d.Close()
	notes := filepath.Join(d.Path, "private-notes")
	os.WriteFile(notes, []byte("valuable"), 0o600)
	rows, err := Recover(base, Stage, "fixture", false, nil)
	if err != nil || len(rows) != 1 || rows[0].State != "retained" {
		t.Fatal(rows, err)
	}
	if data, err := os.ReadFile(notes); err != nil || string(data) != "valuable" {
		t.Fatal("unrecognized content removed")
	}
}

func TestCopiedLeaseDoesNotAuthorizeAnotherDirectory(t *testing.T) {
	base := t.TempDir()
	d := createWork(t, base, stageRecord("fixture"))
	d.Close()
	data, err := os.ReadFile(filepath.Join(d.Path, leaseName))
	if err != nil {
		t.Fatal(err)
	}
	copyDir := filepath.Join(base, Stage+"forensic-copy")
	os.Mkdir(copyDir, 0o700)
	os.WriteFile(filepath.Join(copyDir, leaseName), data, 0o600)
	rows, err := Recover(base, Stage, "fixture", false, nil)
	if err != nil || len(rows) != 2 {
		t.Fatal(rows, err)
	}
	for _, r := range rows {
		if r.Path == copyDir && r.State != "retained" {
			t.Fatal("copied lease authorized cleanup", r)
		}
	}
	if _, err := os.Stat(copyDir); err != nil {
		t.Fatal("forensic copy was removed")
	}
}

func TestRootOwnershipIsRequiredBeforeMutation(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("needs an unprivileged directory owner")
	}
	base := t.TempDir()
	if _, err := Create(base, stageRecord("fixture"), true); err == nil {
		t.Fatal("non-root store accepted")
	}
	if _, err := Recover(base, Stage, "", true, nil); err == nil {
		t.Fatal("non-root recovery store accepted")
	}
	entries, _ := os.ReadDir(base)
	if len(entries) != 0 {
		t.Fatal("refusal modified store")
	}
}

func TestForeignKernelPinIsKeptBeforeCgroupLookup(t *testing.T) {
	base := t.TempDir()
	d := createWork(t, base, Record{Version: 1, Kind: Pin, Image: "fixture", Digest: "sha256:" + strings.Repeat("a", 64), Group: "/sys/fs/cgroup/vm-fixture", Phase: "pinned"})
	d.Record.Scope = "a-different-kernel-and-namespace"
	if err := d.write(); err != nil {
		t.Fatal(err)
	}
	d.Close()
	rows, err := Recover(base, Pin, "fixture", false, func(Record) string { t.Fatal("foreign process references queried locally"); return "" })
	if err != nil || len(rows) != 1 || rows[0].State != "retained" || !strings.Contains(rows[0].Reason, "before the last reboot") {
		t.Fatal(rows, err)
	}
	if _, err := os.Stat(d.Path); err != nil {
		t.Fatal("foreign pin removed")
	}
}

// No process uses a kept pin, so a restart of the host does not matter to it.
func TestKeptPinOfEarlierBootDependsOnVaultsOnly(t *testing.T) {
	base := t.TempDir()
	d := createWork(t, base, Record{Version: 1, Kind: Pin, Image: "fixture", Digest: "sha256:" + strings.Repeat("a", 64), Group: KeptGroup, Phase: "pinned"})
	d.Record.Scope = "an-earlier-boot"
	if err := d.write(); err != nil {
		t.Fatal(err)
	}
	d.Close()
	for _, tc := range []struct{ needed, state string }{{"a vault needs it", "retained"}, {"", "removed"}} {
		rows, err := Recover(base, Pin, "fixture", false, func(Record) string { return tc.needed })
		if err != nil || len(rows) != 1 || rows[0].State != tc.state || rows[0].Reason != tc.needed {
			t.Fatal(tc, rows, err)
		}
	}
}

func TestReconcileVisitsOnlyCommittingScopedIdleStagesWithLeaseHeld(t *testing.T) {
	base := t.TempDir()
	copying := createWork(t, base, stageRecord("fixture"))
	copying.Close()
	foreign := createWork(t, base, stageRecord("other"))
	foreign.Close()
	ready := createWork(t, base, stageRecord("fixture"))
	if err := ready.Committing("sha256:" + strings.Repeat("a", 64)); err != nil {
		t.Fatal(err)
	}
	ready.Close()
	active := createWork(t, base, stageRecord("fixture"))
	if err := active.Committing("sha256:" + strings.Repeat("b", 64)); err != nil {
		t.Fatal(err)
	}
	calls := 0
	rows, err := Reconcile(base, "fixture", false, func(path string, r Record) (string, error) {
		calls++
		if path != ready.Path || r.Digest != ready.Record.Digest {
			t.Fatal("wrong stage", path, r)
		}
		f, err := os.Open(filepath.Join(path, leaseName))
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != syscall.EWOULDBLOCK {
			t.Fatal("resolver has no exclusive lease", err)
		}
		return "resolved without deletion", nil
	})
	if err != nil || calls != 1 || len(rows) != 2 {
		t.Fatal(rows, err, calls)
	}
	for _, r := range rows {
		if r.State != "active" && r.State != "reconciled" {
			t.Fatal(r)
		}
	}
	for _, d := range []*Dir{copying, foreign, ready, active} {
		if _, err := os.Stat(d.Path); err != nil {
			t.Fatal("reconciliation deleted a directory", err)
		}
	}
}
