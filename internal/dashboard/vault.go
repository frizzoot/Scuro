package dashboard

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"scuro/internal/app"
	"scuro/internal/helperipc"
	"scuro/internal/policy"
	"scuro/internal/term"
	"scuro/internal/vaultbackup"
)

const (
	opVaultKeygen  = "dashboard-vault-keygen"
	opVaultBackup  = "dashboard-vault-backup"
	opVaultVerify  = "dashboard-vault-verify"
	opVaultRestore = "dashboard-vault-restore"
)

// vaultKeyMismatchPrefix matches internal/vaultbackup/recovery.go so the
// verification modal can distinguish a wrong recovery key from corruption or
// unreadable files.
const vaultKeyMismatchPrefix = "vault backup: this backup was made for the public recovery key with fingerprint"

type vaultVerifyInfo struct {
	Name        string
	MiB         int
	Fingerprint string
	Boot        *vaultbackup.Boot
}

// vaultProtectionCell formats the PROTECTION column in Assets › Vaults,
// surfacing upgrade state alongside encryption status.
func vaultProtectionCell(v helperipc.VaultInfo) (string, string) {
	switch {
	case v.Error != "":
		return "Unreadable", term.AnsiRed
	case v.UpgradeError != "":
		return "Upgrade failed", term.AnsiRed
	case v.Upgrade == helperipc.VaultUpgradeReady:
		return "Ready for next boot", term.AnsiGreen
	case v.Upgrade == helperipc.VaultUpgradePlanned:
		return "Upgrade planned", term.AnsiYellow
	case v.Mode == helperipc.VaultSealed:
		return "Encrypted", term.AnsiGreen
	default:
		return "Not encrypted", term.AnsiYellow
	}
}

// vaultUpgradeNote returns a plain-language detail line for the selected vault
// when it has an error or an active upgrade state, omitting unavailable action
// hints in read-only mode or while the VM/vault is busy.
func (m *dashModel) vaultUpgradeNote(v helperipc.VaultInfo) (string, bool) {
	canAct := !m.readOnly && !v.InUse && !v.Busy
	switch {
	case v.Error != "":
		return "Problem: " + term.Clean(v.Error), true
	case v.UpgradeError != "":
		msg := "Upgrade failed: " + term.Clean(v.UpgradeError)
		switch {
		case canAct:
			msg += ". Press u to plan again"
		case v.Busy:
			msg += ". Wait for the current vault operation to finish"
		case v.InUse:
			msg += ". Stop the VM to plan again"
		}
		return msg, true
	case v.Upgrade == helperipc.VaultUpgradeReady:
		msg := "Upgrade ready"
		if changes := term.Clean(strings.Join(v.UpgradeChanges, ", ")); changes != "" {
			msg += " (" + changes + ")"
		}
		msg += ". The next start uses the new boot"
		if canAct {
			msg += ". If needed, press Enter then B to start the previous boot once"
		}
		return msg, false
	case v.Upgrade == helperipc.VaultUpgradePlanned:
		msg := "Upgrade planned"
		if changes := term.Clean(strings.Join(v.UpgradeChanges, ", ")); changes != "" {
			msg += " (" + changes + ")"
		}
		switch {
		case canAct:
			msg += ". Press u again to apply"
		case v.Busy:
			msg += ". Wait for the current vault operation to finish"
		case v.InUse:
			msg += ". Stop the VM before applying"
		}
		return msg, true
	}
	return "", false
}

func (m *dashModel) selectedVault() (helperipc.VaultInfo, bool) {
	if m.stor == nil || m.stSec != stVaults || len(m.stor.Vaults) == 0 {
		return helperipc.VaultInfo{}, false
	}
	v := m.stor.Vaults[m.stSel[stVaults]]
	return v, policy.ValidName(v.Name)
}

func (m *dashModel) openVault() *app.DashAction {
	v, ok := m.selectedVault()
	if !ok {
		m.say("No readable vault selected", true)
		return nil
	}
	m.mode, m.vaultName, m.vaultTop = modeVault, v.Name, 0
	m.vaultDetail, m.vaultErr = nil, ""
	return &app.DashAction{Req: helperipc.Request{Op: helperipc.OpVaultShow, Name: v.Name}}
}

func (m *dashModel) vaultKey(k dashKey) *app.DashAction {
	switch k.code {
	case keyEsc:
		m.mode = modeStorage
	case keyTab, keyBackTab:
		return m.tab(k)
	case keyUp:
		m.vaultTop = max(0, m.vaultTop-1)
	case keyDown:
		m.vaultTop++
	case keyPgUp:
		m.vaultTop = max(0, m.vaultTop-max(1, m.h-6))
	case keyPgDn:
		m.vaultTop += max(1, m.h-6)
	case keyRune:
		switch k.r {
		case 'q':
			m.mode = modeStorage // a page: q goes back, as on every other page
		case '?', 'h':
			m.openHelp(modeVault)
		case 'g':
			return m.vaultKeygenPrompt()
		case 'b':
			return m.vaultBackupPrompt()
		case 'v':
			return m.vaultFilePrompt(false)
		case 'r':
			return m.vaultFilePrompt(true)
		case 'u':
			return m.vaultUpgradePrompt()
		case 'B':
			return m.vaultRecover()
		}
	}
	return nil
}

func (m *dashModel) vaultRecover() *app.DashAction {
	if !m.mayChange() {
		return nil
	}
	v := m.vaultDetail
	if v == nil || v.Upgrade == "" || v.InUse || v.Busy || v.Error != "" {
		m.say("Recovery is available for a stopped VM with a pending vault upgrade", true)
		return nil
	}
	return m.start(&app.DashAction{
		Req:  helperipc.Request{Op: helperipc.OpStartSaved, Name: v.Name, VaultUpgrade: helperipc.VaultBootPrevious},
		Busy: "starting the previous boot of " + v.Name,
		Done: "Started the previous boot. The upgrade stays pending.",
	})
}

func (m *dashModel) vaultScreen(w, room int) []string {
	p := detailPage{m: m, w: w}
	p.text("Vault: "+term.Clean(m.vaultName), term.AnsiBold)
	switch {
	case m.vaultErr != "":
		p.text(m.vaultErr, term.AnsiRed)
	case m.vaultDetail == nil:
		p.text("Loading...", "")
	default:
		var b bytes.Buffer
		app.WriteVaultDetails(&b, *m.vaultDetail)
		for _, line := range strings.Split(strings.TrimSpace(b.String()), "\n") {
			p.lines = append(p.lines, m.vaultDetailLines(line, w)...)
		}
		p.gap()
		p.text("A backup keeps the encrypted data and the matching TPM state. Store its private recovery key separately. Keep the original boot images and volumes.", term.AnsiDim)
	}
	return m.pageWindow(p.lines, room, w, &m.vaultTop)
}

func (m *dashModel) vaultDetailLines(line string, w int) []string {
	idx := strings.Index(line, "  ")
	if idx <= 0 {
		var out []string
		for _, chunk := range wrapText(line, max(w-2, 10)) {
			out = append(out, m.fit([]seg{{" " + chunk, ""}}, w, false, ""))
		}
		return out
	}
	label := line[:idx]
	rest := line[idx:]
	val := strings.TrimSpace(rest)
	pad := rest[:len(rest)-len(val)]
	style := ""
	switch label {
	case "Name":
		style = term.AnsiBold
	case "Protection":
		if val == "Encrypted" {
			style = term.AnsiGreen
		} else {
			style = term.AnsiYellow
		}
	case "Unlock":
		style = term.AnsiYellow
	case "Problem", "Upgrade Problem":
		style = term.AnsiRed
	case "Upgrade":
		if strings.HasPrefix(val, "Ready") {
			style = term.AnsiGreen
		} else {
			style = term.AnsiYellow
		}
	}
	prefix := " " + label + pad
	prefixW := textCells(prefix)
	valW := w - prefixW - 1
	if valW < 12 {
		// Too narrow for side-by-side wrapping: put label on its own line and wrap value below.
		out := []string{m.fit([]seg{{" " + label, term.AnsiDim}}, w, false, "")}
		for _, chunk := range wrapText(val, max(w-3, 10)) {
			out = append(out, m.fit([]seg{{"   " + chunk, style}}, w, false, ""))
		}
		return out
	}
	chunks := wrapText(val, valW)
	if len(chunks) == 0 {
		return []string{m.fit([]seg{{prefix, term.AnsiDim}}, w, false, "")}
	}
	indent := strings.Repeat(" ", prefixW)
	out := make([]string, 0, len(chunks))
	for i, chunk := range chunks {
		if i == 0 {
			out = append(out, m.fit([]seg{{prefix, term.AnsiDim}, {chunk, style}}, w, false, ""))
		} else {
			out = append(out, m.fit([]seg{{indent, ""}, {chunk, style}}, w, false, ""))
		}
	}
	return out
}

func (m *dashModel) inVaultContext() bool {
	return (m.mode == modeStorage && m.stSec == stVaults) || m.mode == modeVault
}

func vaultVerifyActivityDetails(info *vaultVerifyInfo, err error) [][2]string {
	if err != nil {
		msg := term.Clean(err.Error())
		if strings.Contains(msg, vaultKeyMismatchPrefix) {
			return [][2]string{{"Reason", "Wrong recovery key for this backup"}, {"Detail", msg}}
		}
		return [][2]string{{"Reason", "Could not verify this backup"}, {"Detail", msg}}
	}
	if info == nil {
		return nil
	}
	rows := [][2]string{
		{"Vault", term.Clean(info.Name)},
		{"Size", fmt.Sprintf("%d MiB", info.MiB)},
		{"Recovery", term.Clean(info.Fingerprint)},
	}
	if info.Boot != nil {
		rows = append(rows, app.BootRows(info.Boot, 0)...)
	}
	return rows
}

func (m *dashModel) showVaultVerifyResult(info *vaultVerifyInfo, err error) {
	back := m.mode
	if back != modeStorage && back != modeVault {
		back = modeStorage
	}
	if err != nil {
		msg := term.Clean(err.Error())
		var lines []infoLine
		if strings.Contains(msg, vaultKeyMismatchPrefix) {
			lines = []infoLine{
				{text: "Wrong recovery key for this backup.", role: infoWarn},
				{text: msg, role: infoPlain},
				{},
				{text: "No vault data was changed. Check that the private identity matches the public recovery key used to create this backup.", role: infoPlain},
			}
		} else {
			lines = []infoLine{
				{text: "Could not verify this backup.", role: infoWarn},
				{text: msg, role: infoPlain},
				{},
				{text: "The backup file may be missing, unreadable, or modified. No vault data was changed.", role: infoPlain},
			}
		}
		m.askMenuStyled("Verification failed", lines, []menuItem{{label: "Close"}}, 0, back, func(int) *app.DashAction { return nil })
		m.menu.tone = dialogDanger
		return
	}
	var lines []infoLine
	if info != nil {
		lines = append(lines,
			infoLine{text: "Vault: " + term.Clean(info.Name), role: infoPlain},
			infoLine{text: fmt.Sprintf("Size: %d MiB", info.MiB), role: infoPlain},
			infoLine{text: "Recovery key: " + term.Clean(info.Fingerprint), role: infoPlain},
		)
		if info.Boot != nil {
			for _, row := range app.BootRows(info.Boot, 0) {
				lines = append(lines, infoLine{text: row[0] + ": " + row[1], role: infoPlain})
			}
		}
	}
	lines = append(lines,
		infoLine{},
		infoLine{text: "Archive integrity and recovery key verified. Guest unlock is not tested until a matching VM starts.", role: infoPlain},
	)
	m.askMenuStyled("Backup verified", lines, []menuItem{{label: "Close"}}, 0, back, func(int) *app.DashAction { return nil })
	m.menu.tone = dialogSuccess
}

// vaultUpgradePrompt moves a vault to the build and settings its VM would boot
// with now. It takes two presses: the first measures the new boot (a short
// start without the workload) and shows what changes; the second asks, then
// moves the key. The helper keeps the plan, so the state survives a restart.
func (m *dashModel) vaultUpgradePrompt() *app.DashAction {
	if !m.mayChange() {
		return nil
	}
	v, ok := m.selectedVault()
	if m.mode == modeVault && m.vaultDetail != nil {
		v, ok = *m.vaultDetail, true
	}
	if !ok {
		m.say("Select a vault first", true)
		return nil
	}
	if v.InUse || v.Busy {
		m.say("Stop the VM and wait for other vault operations to finish", true)
		return nil
	}
	if v.Error != "" || v.Mode != helperipc.VaultSealed {
		m.say("Upgrades require a readable encrypted vault", true)
		return nil
	}
	name := v.Name
	if v.Upgrade == helperipc.VaultUpgradeReady {
		m.say("The next start uses the new versions. Press B to start "+term.Clean(name)+" with the previous ones", false)
		return nil
	}
	if v.Upgrade != helperipc.VaultUpgradePlanned || v.UpgradeError != "" {
		return m.start(&app.DashAction{Req: helperipc.Request{Op: helperipc.OpVaultUpgrade, Name: name, VaultUpgrade: helperipc.VaultUpgradePlan},
			Busy: "checking the new versions of " + name, Done: "Planned the upgrade"})
	}
	back := m.mode
	m.askStorage("Upgrade the vault of "+term.Clean(name)+" to open with the new versions ("+term.Clean(strings.Join(v.UpgradeChanges, ", "))+")? The previous image starts once, without its workload or network. [y/N]",
		app.DashAction{Req: helperipc.Request{Op: helperipc.OpVaultUpgrade, Name: name, VaultUpgrade: helperipc.VaultUpgradeApply, UpgradeID: v.UpgradeID},
			Busy: "upgrading the vault of " + name, Done: "Upgraded the vault. The next start uses the new versions."}, false)
	m.confirmBack = back
	return nil
}

// askVaultPath accepts the same home-relative paths a shell expands for the CLI.
func (m *dashModel) askVaultPath(label string, back dashMode, done func(string) *app.DashAction) {
	m.askText(label, back, func(path string) *app.DashAction {
		if path == "~" || strings.HasPrefix(path, "~/") {
			home, err := os.UserHomeDir()
			if err != nil {
				m.say("Cannot find the home directory. Enter an absolute path.", true)
				return nil
			}
			path = filepath.Join(home, strings.TrimPrefix(path, "~"))
		}
		return done(path)
	})
}

func (m *dashModel) vaultBackupPrompt() *app.DashAction {
	if !m.mayChange() {
		return nil
	}
	v, ok := m.selectedVault()
	if m.mode == modeVault && m.vaultDetail != nil {
		v, ok = *m.vaultDetail, true
	}
	if !ok {
		m.say("Select a vault first", true)
		return nil
	}
	if v.InUse || v.Busy {
		m.say("Stop the VM and wait for other vault operations to finish", true)
		return nil
	}
	if v.Error != "" || v.Mode != helperipc.VaultSealed {
		m.say("Backups require a readable encrypted vault", true)
		return nil
	}
	name := v.Name
	back := m.mode
	m.askVaultPath("New backup file path:", back, func(path string) *app.DashAction {
		if path == "" {
			m.say("A new backup file path is required", true)
			return nil
		}
		m.askVaultPath("Public recovery key file path:", back, func(recipient string) *app.DashAction {
			if recipient == "" {
				m.say("A public recovery key file is required", true)
				return nil
			}
			return m.start(&app.DashAction{Local: true, Req: helperipc.Request{Op: opVaultBackup}, Argv: []string{name, recipient, path}, Busy: "backing up vault " + name, Done: "Saved the backup. Keep its recovery identity and the original boot software separately"})
		})
		return nil
	})
	return nil
}

func (m *dashModel) vaultFilePrompt(restore bool) *app.DashAction {
	if restore && !m.mayChange() {
		return nil
	}
	back := m.mode
	prompt := func(name string) *app.DashAction {
		m.askVaultPath("Existing backup file path:", back, func(path string) *app.DashAction {
			if path == "" {
				m.say("A backup file path is required", true)
				return nil
			}
			m.askVaultPath("Private recovery key file path:", back, func(identity string) *app.DashAction {
				if identity == "" {
					m.say("A private recovery key file path is required", true)
					return nil
				}
				if restore {
					m.askStorage("Restore vault "+term.Clean(name)+"? Scuro refuses if a vault with that name already exists. No VM will start. [y/N]",
						app.DashAction{Local: true, Req: helperipc.Request{Op: opVaultRestore}, Argv: []string{name, path, identity}, Busy: "restoring vault " + name, Done: "Restored the vault. Start a matching VM to verify the unlock."}, false)
					m.confirmBack = back
					return nil
				}
				if m.busy != "" {
					m.say("Wait for the current operation to finish", true)
					return nil
				}
				a := &app.DashAction{Local: true, Req: helperipc.Request{Op: opVaultVerify}, Argv: []string{path, identity}, Busy: "verifying vault backup", Done: "Verified the backup. The unlock was not verified"}
				m.busy = a.Busy
				return a // verification also works in the read-only dashboard
			})
			return nil
		})
		return nil
	}
	if !restore {
		return prompt("")
	}
	m.askText("Original vault name from the backup:", back, func(name string) *app.DashAction {
		if !policy.ValidName(name) {
			m.say("Use the backup's original vault name", true)
			return nil
		}
		return prompt(name)
	})
	return nil
}

func (m *dashModel) vaultKeygenPrompt() *app.DashAction {
	if !m.mayChange() {
		return nil
	}
	m.askVaultPath("New directory for recovery keys:", m.mode, func(path string) *app.DashAction {
		if path == "" {
			m.say("A new directory is required", true)
			return nil
		}
		return m.start(&app.DashAction{Local: true, Req: helperipc.Request{Op: opVaultKeygen}, Argv: []string{path},
			Busy: "generating recovery keys", Done: "Saved the recovery keys. Keep identity.key separate from the backup"})
	})
	return nil
}

func runVaultAction(a app.DashAction) (*helperipc.Response, error) {
	switch a.Req.Op {
	case opVaultKeygen:
		if len(a.Argv) != 1 {
			return nil, errors.New("invalid recovery-key arguments")
		}
		fingerprint, err := app.WriteVaultKeys(a.Argv[0])
		return &helperipc.Response{Log: "Public recovery key fingerprint " + fingerprint}, sanitizeVaultErr(err, a.Argv[0])
	case opVaultBackup:
		if len(a.Argv) != 3 {
			return nil, errors.New("invalid backup arguments")
		}
		saved, err := app.BackupVaultFile(context.Background(), app.VaultBackup{Name: a.Argv[0], RecipientFile: a.Argv[1], File: a.Argv[2]})
		return &helperipc.Response{Log: "Public recovery key fingerprint " + saved.Fingerprint}, err
	case opVaultRestore:
		if len(a.Argv) != 3 {
			return nil, errors.New("invalid restore arguments")
		}
		return &helperipc.Response{}, sanitizeVaultErr(app.RestoreVaultFile(a.Argv[0], a.Argv[1], a.Argv[2]), a.Argv[2])
	case opVaultVerify:
		resp, _, err := runVaultVerifyAction(a)
		return resp, err
	}
	return nil, errors.New("unknown vault operation")
}

func runVaultVerifyAction(a app.DashAction) (*helperipc.Response, *vaultVerifyInfo, error) {
	if len(a.Argv) != 2 {
		return nil, nil, errors.New("invalid verification arguments")
	}
	b, err := app.VerifyVaultFile(a.Argv[0], a.Argv[1])
	if err != nil {
		return &helperipc.Response{}, nil, sanitizeVaultErr(err, a.Argv[1])
	}
	resp := &helperipc.Response{Log: fmt.Sprintf("Vault %s, public recovery key fingerprint %s", b.Name, b.RecipientFingerprint)}
	if b.Name != "" {
		resp.Vaults = []helperipc.VaultInfo{{Name: b.Name}}
	}
	info := &vaultVerifyInfo{
		Name:        b.Name,
		MiB:         b.MiB,
		Fingerprint: b.RecipientFingerprint,
		Boot:        b.Boot,
	}
	return resp, info, nil
}

// sanitizeVaultErr strips private recovery identity file paths from error text
// so they are never recorded in session history.
func sanitizeVaultErr(err error, secretPaths ...string) error {
	if err == nil {
		return nil
	}
	msg := err.Error()
	for _, p := range secretPaths {
		if p == "" {
			continue
		}
		msg = strings.ReplaceAll(msg, p, "recovery identity file")
		if short := app.HomeShort(p); short != "" && short != p {
			msg = strings.ReplaceAll(msg, short, "recovery identity file")
		}
	}
	if msg == err.Error() {
		return err
	}
	return errors.New(msg)
}
