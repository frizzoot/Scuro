package cli

import (
	"errors"
	"strings"
	"sync/atomic"
	"testing"

	"scuro/internal/app"
	"scuro/internal/helperipc"
)

func TestPRRecoveryCannotIdentifyDiskByName(t *testing.T) {
	j := tryJob{name: "web-try-abcdef", instance: "i1"}
	// A persistent disk with the same name may now belong to a newer VM.
	be := func(req helperipc.Request) (*helperipc.Response, error) {
		return &helperipc.Response{Disks: []helperipc.DiskInfo{{Name: req.Name, Ephemeral: false}}}, nil
	}
	disk := diskStateOf(be, j.name, true, "removed")
	hint := j.recovery(tryCleanup{VM: "removed", Vault: "none", Err: errors.New("cleanup unconfirmed")}, disk, false)
	if strings.Contains(hint, "disk rm "+j.name) {
		t.Fatalf("unverified deletion suggested: %s", hint)
	}
}
func TestPRMissingOutputAfterRemoval(t *testing.T) {
	j := tryJob{name: "web-try-abcdef", instance: "i1"}
	h := j.recovery(tryCleanup{VM: "removed", Vault: "removed"}, "none", true)
	if strings.Contains(h, "scuro cp") {
		t.Fatalf("copy offered after removal: %q", h)
	}
}
func TestPRUnreadableDiskReport(t *testing.T) {
	var out strings.Builder
	writeReport(&out, &app.ReportData{Disks: []helperipc.DiskInfo{{Name: "broken", Unreadable: true}}}, true)
	if !strings.Contains(strings.ToLower(out.String()), "unreadable") {
		for _, line := range strings.Split(out.String(), "\n") {
			if strings.Contains(line, "broken") || strings.Contains(line, "Disks") {
				t.Log(line)
			}
		}
		t.Fatal("no unreadable disk warning")
	}
}

// When the active rules match but the saved policy differs, an empty live
// diff is not evidence that saving is a removal-only change.
func TestPRSavedPolicyChangeNeedsConfirmation(t *testing.T) {
	var written atomic.Bool
	var previewed atomic.Bool
	scriptedDaemon(t, func(req helperipc.Request) helperipc.Response {
		if req.Op != helperipc.OpApply {
			return helperipc.Response{Error: "unexpected operation"}
		}
		if req.DryRun {
			previewed.Store(true)
		} else {
			written.Store(true)
		}
		return helperipc.Response{Apply: &helperipc.ApplyResult{Live: true, SavedDiffers: true, Base: "base", OnlyRemoves: false}}
	})
	var out, errb strings.Builder
	rc := policyApplyCmd([]string{"debian", "../../images/debian/policy.json"}, &out, &errb)
	if !previewed.Load() {
		t.Fatalf("no preview: %s", errb.String())
	}
	if written.Load() || rc == 0 {
		t.Fatalf("without -y and no terminal, sent write=%v rc=%d: %s%s", written.Load(), rc, out.String(), errb.String())
	}
}
