package daemon

import (
	"testing"

	"scuro/internal/helperipc"
)

func TestGuestRebootWaitsForItsOwnExitAndBootsOnce(t *testing.T) {
	d, h := newLife(t)
	first := must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStart, Policy: pol, Image: "base"})).VMs[0]
	if err := d.queueGuestRestart("demo", 1000, first.Instance); err != nil {
		t.Fatal(err)
	}
	d.Shutdown = func(string) error { t.Fatal("reboot must not ask a name-based shutdown"); return nil }
	if done, err := d.guestRestartStep("demo", 1000, first.Instance); err != nil || done {
		t.Fatalf("restarted a still-running guest: done=%v err=%v", done, err)
	}
	if h.did("stop demo") || h.did("powerdown demo") {
		t.Fatal("guest reboot forced a stop")
	}
	h.exit("demo") // the source agent carries out its own clean poweroff
	list := must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpList, All: true}))
	if len(list.VMs) != 1 || list.VMs[0].State != helperipc.StateStopped {
		t.Fatalf("inventory should observe the powered off source: %+v", list.VMs)
	}
	if _, ok := d.VMs.ByName("demo"); ok {
		t.Fatal("inventory retained the old route after poweroff")
	}
	if done, err := d.guestRestartStep("demo", 1000, first.Instance); err != nil || !done {
		t.Fatalf("did not start fresh after poweroff: done=%v err=%v", done, err)
	}
	second, live, err := d.helperVM("demo")
	if err != nil || !live || second.Instance == first.Instance {
		t.Fatal("reboot did not create a fresh lifetime")
	}
	if _, err := d.guestRestartStep("demo", 1000, first.Instance); err == nil {
		t.Fatal("same guest reboot started twice")
	}
}

func TestGuestRebootCannotActOnOwnerReplacementOrStop(t *testing.T) {
	for _, replace := range []bool{false, true} {
		d, h := newLife(t)
		first := must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStart, Policy: pol, Image: "base"})).VMs[0]
		if err := d.queueGuestRestart("demo", 1000, first.Instance); err != nil {
			t.Fatal(err)
		}
		// A queued request pauses while the guest is still running.
		if done, err := d.guestRestartStep("demo", 1000, first.Instance); err != nil || done {
			t.Fatal(err)
		}
		must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStop, Name: "demo", Force: true}))
		if replace {
			must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStartSaved, Name: "demo"}))
		}
		h.mu.Lock()
		before, starts := h.vms["demo"], h.next
		h.mu.Unlock()
		if _, err := d.guestRestartStep("demo", 1000, first.Instance); err == nil {
			t.Fatal("stale guest request survived the owner's stop/replacement")
		}
		if err := d.GuestRestart("demo", 1000, first.Instance); err == nil {
			t.Fatal("stale guest request was acknowledged")
		}
		h.mu.Lock()
		after, afterStarts := h.vms["demo"], h.next
		h.mu.Unlock()
		if after.Instance != before.Instance || afterStarts != starts {
			t.Fatal("stale request changed the owner's selected lifetime")
		}
	}
}

func TestGuestRebootDoesNotOverrideExecutionHold(t *testing.T) {
	d, h := newControlLife(t)
	first := must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStart, Policy: pol, Image: "base"})).VMs[0]
	if err := d.queueGuestRestart("demo", 1000, first.Instance); err != nil {
		t.Fatal(err)
	}
	must(t, changeControl(d, 1000, false, helperipc.ControlVMsPause))
	if err := d.GuestRestart("demo", 1000, first.Instance); err == nil {
		t.Fatal("paused guest reboot was acknowledged")
	}
	h.exit("demo")
	if _, err := d.guestRestartStep("demo", 1000, first.Instance); err == nil {
		t.Fatal("queued reboot overrode a later execution hold")
	}
	if _, live, err := d.helperVM("demo"); err != nil || live {
		t.Fatal("execution hold did not preserve the stopped state")
	}
}

func TestHostStopAfterGuestPoweroffCancelsQueuedReboot(t *testing.T) {
	d, h := newLife(t)
	first := must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStart, Policy: pol, Image: "base"})).VMs[0]
	if err := d.queueGuestRestart("demo", 1000, first.Instance); err != nil {
		t.Fatal(err)
	}
	h.exit("demo")
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpList}))
	refused(t, "already stopped", d.DoAs(1000, helperipc.Request{Op: helperipc.OpStop, Name: "demo"}))
	if _, err := d.guestRestartStep("demo", 1000, first.Instance); err == nil {
		t.Fatal("reboot survived an explicit stop between instances")
	}
	if _, live, err := d.helperVM("demo"); err != nil || live {
		t.Fatal("VM did not stay stopped")
	}
}
