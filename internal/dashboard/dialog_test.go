package dashboard

import (
	"errors"
	"strings"
	"testing"

	"scuro/internal/app"
	"scuro/internal/helperipc"
	"scuro/internal/vaultbackup"
)

func TestLateVerifyPreservesActiveFilterPrompt(t *testing.T) {
	cases := []struct {
		name string
		res  dashResult
		want string
	}{
		{
			name: "success",
			res: dashResult{
				act:         app.DashAction{Local: true, Req: helperipc.Request{Op: opVaultVerify}, Argv: []string{"/tmp/bak.tar", "/tmp/id.key"}, Done: "Verified the backup"},
				resp:        &helperipc.Response{Log: "Vault web, public recovery key fingerprint fp123", Vaults: []helperipc.VaultInfo{{Name: "web"}}},
				vaultVerify: &vaultVerifyInfo{Name: "web", MiB: 2048, Fingerprint: "fp123"},
			},
			want: "fp123",
		},
		{
			name: "failure",
			res: dashResult{
				act:  app.DashAction{Local: true, Req: helperipc.Request{Op: opVaultVerify}, Argv: []string{"/tmp/bak.tar", "/tmp/id.key"}},
				resp: &helperipc.Response{},
				err:  errors.New(vaultKeyMismatchPrefix + " otherfp"),
			},
			want: "Wrong recovery key",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := testModel()
			m.w, m.h = 100, 30
			m.mode = modeList
			press(m, "/")
			for _, ch := range "web" {
				m.key(dashKey{code: keyRune, r: ch})
			}
			if m.mode != modeText || string(m.text.buf) != "web" {
				t.Fatalf("filter prompt setup failed: mode=%v buf=%q", m.mode, string(m.text.buf))
			}
			m.result(tc.res)
			if m.mode != modeText || string(m.text.buf) != "web" {
				t.Fatalf("late verify interrupted filter prompt: mode=%v buf=%q", m.mode, string(m.text.buf))
			}
			if m.dialogBox.active {
				t.Fatal("late verify opened floating dialog on unrelated screen")
			}
			if len(m.msgs) == 0 {
				t.Fatal("late verify did not record Activity entry")
			}
			m.mode = modeMessages
			m.actDetail = m.msgs[len(m.msgs)-1].id
			if out := plainScreen(m); !strings.Contains(out, tc.want) {
				t.Errorf("Activity entry missing %q:\n%s", tc.want, out)
			}
		})
	}
}

func TestFloatingVerifyDialogInputCaptureAndRestoration(t *testing.T) {
	m := storageModel()
	m.color = true
	m.depth = depthTrue
	m.fine = true
	m.set.Theme = "Catppuccin Mocha"
	m.w, m.h = 110, 26
	m.mode = modeVault
	m.vaultName = "notes"
	m.vaultDetail = &m.stor.Vaults[1]
	// Use a tall vault detail (long UpgradeError) so scroll offset 2 is valid.
	m.stor.Vaults[1].UpgradeError = strings.Repeat("long upgrade error detail line ", 40)
	m.vaultTop = 2

	act := app.DashAction{Local: true, Req: helperipc.Request{Op: opVaultVerify}, Argv: []string{"/tmp/bak.tar", "/tmp/id.key"}, Done: "Verified the backup"}
	m.result(dashResult{
		act:  act,
		resp: &helperipc.Response{Log: "Vault notes, public recovery key fingerprint fp999", Vaults: []helperipc.VaultInfo{{Name: "notes"}}},
		vaultVerify: &vaultVerifyInfo{
			Name:        "notes",
			MiB:         1024,
			Fingerprint: "fp999",
			Boot:        &vaultbackup.Boot{Image: "debian", ManifestDigest: "sha256:abc"},
		},
	})
	screen := m.themed(m.render())
	m.drawn = strings.Split(screen, "\n")
	if !m.dialogBox.active {
		t.Fatal("expected centered floating dialog for Backup verified")
	}
	plain := stripSGR(screen)
	for _, want := range []string{"╭─ Backup verified", "Vault: notes", "fp999", "Image: debian"} {
		if !strings.Contains(plain, want) {
			t.Errorf("floating verify dialog missing %q:\n%s", want, plain)
		}
	}

	// Backdrop click outside dialog and Tab must NOT leave dialog or change vaultTop.
	m.mouseKey(dashKey{code: keyClick, x: 1, y: 2}) // row 1 (primary tabs)
	m.mouseKey(dashKey{code: keyClick, x: 2, y: m.dialogBox.top + 1})
	m.mouseKey(dashKey{code: keyWheelDown, x: 2, y: 5})
	m.key(dashKey{code: keyTab})
	if m.mode != modeMenu || m.vaultTop != 2 {
		t.Fatalf("input leaked through floating dialog: mode=%v vaultTop=%d", m.mode, m.vaultTop)
	}

	// Dismissing with Enter restores modeVault and exact scroll offset.
	press(m, "\r")
	if m.mode != modeVault || m.vaultTop != 2 {
		t.Fatalf("dismissing dialog did not restore state: mode=%v vaultTop=%d", m.mode, m.vaultTop)
	}

	// Subsequent failure must not reuse any metadata from earlier success.
	m.result(dashResult{
		act:  act,
		resp: &helperipc.Response{},
		err:  errors.New(vaultKeyMismatchPrefix + " otherfp"),
	})
	failOut := stripSGR(m.themed(m.render()))
	if !strings.Contains(failOut, "╭─ Verification failed") || strings.Contains(failOut, "fp999") || strings.Contains(failOut, "Vault: notes") {
		t.Errorf("failure dialog leaked prior success or missed heading:\n%s", failOut)
	}
}

func TestFloatingConfirmResizeAndFallback(t *testing.T) {
	m := testModel()
	m.color = true
	m.depth = depthTrue
	m.fine = true
	m.set.Theme = "Nord"
	m.w, m.h = 100, 30
	m.setVMs([]helperipc.VMInfo{
		{Name: "web", State: helperipc.StateRunning, Image: "debian"},
		{Name: "api", State: helperipc.StateRunning, Image: "debian"},
	})
	m.mode = modeConfirm
	m.confirmBack = modeList
	m.prompt = "Force stop web? Unsaved work inside the VM will be lost. [y/N]"
	m.promptDanger = true
	m.confirm = &app.DashAction{Req: helperipc.Request{Op: helperipc.OpStop, Name: "web"}}

	// At 100x30 confirmation floats centered.
	m.drawn = strings.Split(m.render(), "\n")
	if !m.dialogBox.active {
		t.Fatal("expected floating confirmation at 100x30")
	}
	// Out-of-bounds click and wheel must not change underlying selection.
	m.mouseKey(dashKey{code: keyClick, x: 2, y: 2})
	m.mouseKey(dashKey{code: keyWheelDown, x: 10, y: 10})
	if m.sel != 0 || m.mode != modeConfirm {
		t.Fatalf("input leaked during confirmation: sel=%d mode=%v", m.sel, m.mode)
	}

	// Resize to 50x14 falls back cleanly to bottom-anchored confirmation.
	m.w, m.h = 50, 14
	m.drawn = strings.Split(m.render(), "\n")
	if m.dialogBox.active {
		t.Fatal("narrow 50x14 terminal should fall back from floating dialog")
	}

	// Pressing any key other than y cancels safely and restores selection.
	press(m, "n")
	if m.mode != modeList || m.sel != 0 {
		t.Fatalf("cancel did not restore list: mode=%v sel=%d", m.mode, m.sel)
	}
}
