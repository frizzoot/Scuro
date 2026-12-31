package dashboard

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"scuro/internal/app"
	"scuro/internal/helperipc"
)

func TestMessagesOutlastTheStatusLine(t *testing.T) {
	m := testModel()
	m.say("cannot reach the daemon", true)
	m.say("cannot reach the daemon", true) // a repeat is kept once
	m.say("stopped web", false)
	// The status line fades; the history does not.
	m.statusAt = time.Now().Add(-time.Minute)
	m.expireStatus()
	if m.status != "" {
		t.Fatal("the status line did not fade")
	}
	press(m, "m")
	if m.mode != modeMessages {
		t.Fatalf("mode %v", m.mode)
	}
	out := plainRender(m)
	if !strings.Contains(out, "Cannot reach the daemon") || !strings.Contains(out, "Stopped web") || strings.Count(out, "Cannot reach the daemon") != 1 {
		t.Errorf("messages:\n%s", out)
	}
	if press(m, "\x1b"); m.mode != modeList {
		t.Errorf("Esc did not go back: %v", m.mode)
	}
	// From Details, back returns to Details.
	m.openInfo()
	press(m, "m")
	press(m, "\x1b")
	if m.mode != modeInfo {
		t.Errorf("back from messages: %v", m.mode)
	}
	// The history is bounded.
	for i := 0; i < maxMessages+20; i++ {
		m.say("message "+strings.Repeat("x", i%7)+string(rune('a'+i%26))+string(rune('a'+i/26)), false)
	}
	if len(m.msgs) > maxMessages {
		t.Errorf("%d messages kept", len(m.msgs))
	}
	_ = helperipc.StateRunning
}

// A list that cannot be read must not look like an empty host, and the
// message must fit an 80-column terminal.
func TestUnreadableListIsNotAnEmptyHost(t *testing.T) {
	m := testModel()
	m.w, m.h = 80, 24
	m.result(dashResult{act: app.DashAction{Req: helperipc.Request{Op: helperipc.OpList}}, err: errors.New("dial unix /run/scuro/scuro.sock: connect: no such file or directory")})
	out := plainRender(m)
	if !strings.Contains(out, "VM count unknown") || strings.Contains(out, "0 running") {
		t.Errorf("unreadable list:\n%s", out)
	}
	if !strings.Contains(out, "file or directory") || !strings.Contains(out, "Host › Doctor") {
		t.Errorf("the error or the next place to look is cut:\n%s", out)
	}
}

// A y/N question longer than the window wraps; its consequence stays on screen.
func TestLongQuestionsWrapAndKeepTheirWarning(t *testing.T) {
	for _, w := range []int{80, 120} {
		m := storageModel()
		m.w, m.h = w, 24
		m.stSec = stGPUs
		m.stSel[stGPUs] = 1
		press(m, "t")
		if m.mode != modeConfirm {
			t.Fatalf("no question at %d columns", w)
		}
		out := plainScreen(m)
		for _, want := range []string{"Hand 0000:02:00.0 to VMs?", "stops the desktop", "asks for your password. [y/N]"} {
			if !strings.Contains(strings.Join(strings.Fields(out), " "), want) {
				t.Errorf("%d columns: %q missing from\n%s", w, want, out)
			}
		}
		lines := strings.Split(out, "\n")
		if len(lines) != 24 {
			t.Errorf("%d columns: %d lines, want 24", w, len(lines))
		}
		for _, l := range lines {
			if len([]rune(l)) > w {
				t.Errorf("%d columns: line too wide: %q", w, l)
			}
		}
		if last := strings.Join(strings.Fields(lines[len(lines)-1]), " "); !strings.Contains(last, "y Confirm") {
			t.Errorf("key line %q", lines[len(lines)-1])
		}
	}
}

func TestConfirmationRequiresRoomForTheWholeQuestion(t *testing.T) {
	m := storageModel()
	m.w, m.h = 34, 7
	m.stSec = stGPUs
	m.stSel[stGPUs] = 1
	press(m, "t")
	out := plainScreen(m)
	if !strings.Contains(out, "Resize to confirm") || strings.Contains(out, "y Confirm") {
		t.Fatalf("short window offers confirmation:\n%s", out)
	}
	if a := press(m, "y"); a != nil || m.mode != modeConfirm {
		t.Fatalf("hidden consequence was accepted: action %+v, mode %v", a, m.mode)
	}

	m.h = 24
	out = strings.Join(strings.Fields(plainScreen(m)), " ")
	if !strings.Contains(out, "stops the desktop") || !strings.Contains(out, "asks for your password. [y/N]") {
		t.Fatalf("resized question lost its consequence: %q", out)
	}
	if a := click(m, m.h-1, "y Confirm"); a == nil || a.Req.Op != opGPUHandoff {
		t.Fatalf("visible confirmation refused: %+v", a)
	}
}

func TestActivityTargetsIncludeResourceKindAndNeverJumpToSameNameVM(t *testing.T) {
	// Exercise actual Argv shapes produced by storage.go, actions.go, and vault.go.
	m := testModel()
	cases := []struct {
		act  app.DashAction
		resp *helperipc.Response
		want string
	}{
		{app.DashAction{Req: helperipc.Request{Op: helperipc.OpImageRemove, Name: "workbench"}}, &helperipc.Response{}, "Image workbench"},
		{app.DashAction{Req: helperipc.Request{Op: opImageSign}, Argv: []string{"web"}}, &helperipc.Response{}, "Image web"},
		{app.DashAction{Req: helperipc.Request{Op: opVaultBackup}, Argv: []string{"web", "/tmp/pub", "/tmp/bak"}}, &helperipc.Response{}, "Vault web"},
		{app.DashAction{Req: helperipc.Request{Op: opVaultRestore}, Argv: []string{"web", "/tmp/bak", "/tmp/id"}}, &helperipc.Response{}, "Vault web"},
		{app.DashAction{Req: helperipc.Request{Op: opVaultVerify}, Argv: []string{"/tmp/bak", "/tmp/id"}}, &helperipc.Response{Vaults: []helperipc.VaultInfo{{Name: "web"}}}, "Vault web"},
		{app.DashAction{Req: helperipc.Request{Op: opVaultKeygen}, Argv: []string{"/tmp/id"}}, &helperipc.Response{}, "Vault recovery keys"},
		{app.DashAction{Req: helperipc.Request{Op: helperipc.OpDiskRemove, Name: "web"}}, &helperipc.Response{}, "Disk web"},
		{app.DashAction{Req: helperipc.Request{Op: opGPUHandoff}, Argv: []string{"start", "0000:01:00.0"}}, &helperipc.Response{}, "GPU 0000:01:00.0"},
	}
	for _, tc := range cases {
		rec := message{}
		m.actionTarget(&rec, &dashResult{act: tc.act, resp: tc.resp})
		if rec.target != tc.want {
			t.Errorf("%s: target=%q, want %q", tc.act.Req.Op, rec.target, tc.want)
		}
		if rec.vm != "" {
			t.Errorf("%s: non-VM action set rec.vm=%q (would jump to unrelated same-name VM)", tc.act.Req.Op, rec.vm)
		}
	}

	// Failed vault verification must scrub the private recovery identity path from error/Activity.
	secretPath := "/tmp/private-vault-dir/my-recovery.key"
	act := app.DashAction{Local: true, Req: helperipc.Request{Op: opVaultVerify}, Argv: []string{"/tmp/no-such-archive.tar", secretPath}}
	resp, err := runVaultAction(act)
	if err == nil {
		t.Fatal("expected runVaultAction to fail on missing files")
	}
	if strings.Contains(err.Error(), secretPath) || strings.Contains(err.Error(), "my-recovery.key") {
		t.Fatalf("vault error leaked recovery identity path: %q", err.Error())
	}
	m.result(dashResult{act: act, resp: resp, err: err})
	if strings.Contains(m.status, "my-recovery.key") {
		t.Fatalf("status leaked recovery identity path: %q", m.status)
	}
	for _, msg := range m.msgs {
		if strings.Contains(fmt.Sprintf("%+v", msg), "my-recovery.key") {
			t.Fatalf("Activity leaked recovery identity path: %+v", msg)
		}
	}
}
