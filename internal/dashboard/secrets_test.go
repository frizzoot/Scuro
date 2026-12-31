package dashboard

import (
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"scuro/internal/app"
	"scuro/internal/credential"
	"scuro/internal/daemon"
	"scuro/internal/helperipc"
	"scuro/internal/proto"
	"scuro/internal/term"
)

func secretsModel() *dashModel {
	m := testModel()
	m.setSecrets([]helperipc.TypedSecretInfo{
		{Type: credential.Opaque, Schema: 1, Revision: 1, Fields: []string{"value"}, SecretInfo: helperipc.SecretInfo{Name: "gh", OwnerUID: 1005, Set: 1700000000, Sealed: true, UsedBy: []string{"web", "old"}}},
		{Type: credential.Opaque, Schema: 1, Revision: 1, Fields: []string{"value"}, SecretInfo: helperipc.SecretInfo{Name: "spare", OwnerUID: 1005, Set: 1700000100}},
	})
	return m
}

func TestTabSwitchesScreens(t *testing.T) {
	m := testModel()
	a := press(m, "\t")
	if m.mode != modeNet || a == nil || a.Req.Op != helperipc.OpNetwork {
		t.Fatalf("Tab: mode %v act %+v", m.mode, a)
	}
	press(m, "\x1b[Z")
	if m.mode != modeList {
		t.Fatalf("Shift-Tab did not go back: %v", m.mode)
	}
	// Secrets are the third section of the Access screen.
	press(m, "5")
	press(m, "]")
	if a = press(m, "]"); m.mode != modeSecrets || a == nil || a.Req.Op != helperipc.OpSecretListTyped {
		t.Fatalf("] on Policies did not open Secrets: mode %v act %+v", m.mode, a)
	}
	press(m, "2")
	if m.mode != modeList {
		t.Fatal("2 did not go back")
	}
}

func TestNewSecretIsHiddenAndSent(t *testing.T) {
	m := secretsModel()
	m.mode = modeSecrets
	press(m, "n")
	if m.mode != modeInput {
		t.Fatal("n should ask for a name")
	}
	press(m, "Bad Name\r") // invalid: stays on the name step
	if m.in.step != stepName {
		t.Fatal("invalid name accepted")
	}
	press(m, "\x7f\x7f\x7f\x7f\x7f\x7f\x7f\x7f\x7f") // clear it
	press(m, "tok\r")
	if m.in.step != stepType || m.in.name != "tok" {
		t.Fatalf("step %v name %q", m.in.step, m.in.name)
	}
	press(m, "\r") // API key is the default; choose before entering the value.
	press(m, "s3cr3t-value")
	m.w, m.h = 100, 20
	if out := m.render(); strings.Contains(out, "s3cr3t") || strings.Contains(inputLine(m), "s3cr3t") {
		t.Fatalf("the value reached the screen: %q", out)
	}
	before := len(inputLine(m))
	press(m, "x")
	if len(inputLine(m)) != before {
		t.Fatal("the prompt changes with the value, so its length shows")
	}
	if a := press(m, "\r"); a == nil || a.Req.Op != helperipc.OpSecretSetTyped || a.Req.Credential == nil || a.Req.Credential.Fields.Value != "s3cr3t-valuex" || !a.Req.SecretCreateOnly {
		t.Fatalf("bad store action %+v", a)
	}
	if m.mode != modeSecrets {
		t.Fatalf("mode after store: %v", m.mode)
	}
}

func TestSecretValueSentOnce(t *testing.T) {
	m := secretsModel()
	m.mode = modeSecrets
	press(m, "j")  // spare
	press(m, "\r") // open it
	press(m, "e")
	press(m, "pw")
	var act *app.DashAction
	for _, k := range parseKeys([]byte("\r")) {
		act = m.key(k)
	}
	if act == nil || act.Req.Op != helperipc.OpSecretSetTyped || act.Req.Name != "spare" || act.Req.Credential == nil || act.Req.Credential.Fields.Value != "pw" || act.Req.SecretRevision != 1 {
		t.Fatalf("bad action %+v", act)
	}
	if len(m.in.buf) != 0 {
		t.Fatal("typed value kept after sending")
	}
	if m.mode != modeSecret {
		t.Fatalf("should return to the secret's page, mode %v", m.mode)
	}
	if strings.Contains(act.Busy+act.Done, "pw") {
		t.Fatal("value in a status text")
	}
}

func TestSecretEscapeCancelsAndWipes(t *testing.T) {
	m := secretsModel()
	m.mode = modeSecrets
	press(m, "\r")
	press(m, "e")
	press(m, "abc")
	buf := m.in.buf
	press(m, "\x1b")
	if m.mode != modeSecret || len(m.in.buf) != 0 {
		t.Fatal("Esc did not cancel")
	}
	for _, b := range buf {
		if b != 0 {
			t.Fatal("typed bytes not wiped")
		}
	}
}

func TestRemoveSecretAsksAndNamesUsers(t *testing.T) {
	m := secretsModel()
	m.mode = modeSecrets
	press(m, "d") // not a list key: nothing happens
	if m.mode != modeSecrets {
		t.Fatal("d must act on an opened secret only")
	}
	press(m, "\r")
	press(m, "d")
	if m.mode != modeConfirm || !strings.Contains(m.prompt, "web, old") {
		t.Fatalf("prompt %q mode %v", m.prompt, m.mode)
	}
	a := press(m, "y")
	if a == nil || a.Req.Op != helperipc.OpSecretRemove || a.Req.Name != "gh" {
		t.Fatalf("bad action %+v", a)
	}
	if m.mode != modeSecret {
		t.Fatalf("a confirmed remove keeps the page until it is done: %v", m.mode)
	}
	m.busy = ""
	m.result(dashResult{act: *a, resp: &helperipc.Response{}})
	if m.mode != modeSecrets {
		t.Fatalf("after removing, the list should show: %v", m.mode)
	}
}

func TestReadOnlyChangesNothing(t *testing.T) {
	m := secretsModel()
	m.readOnly = true
	for _, keys := range []string{"s", "S", "r", "p", "b", "d", "y"} {
		if a := press(m, keys); a != nil {
			t.Fatalf("read-only sent %q: %+v", keys, a)
		}
		m.mode = modeList
	}
	m.mode = modeSecrets
	for _, keys := range []string{"n", "\r", "e", "d", "y"} {
		if a := press(m, keys); a != nil || m.mode == modeInput || m.mode == modeConfirm {
			t.Fatalf("read-only secret key %q: act %+v mode %v", keys, a, m.mode)
		}
	}
	if !m.statusE {
		t.Fatal("no message")
	}
	if a := m.start(&app.DashAction{Req: helperipc.Request{Op: helperipc.OpStop, Name: "web"}}); a != nil {
		t.Fatal("start must refuse in read-only mode")
	}
	// Looking still works.
	m.mode = modeList
	if a := press(m, "i"); a == nil || a.Req.Op != helperipc.OpInfo {
		t.Fatal("details must still work")
	}
	for op := range readOnlyOps {
		switch op {
		case helperipc.OpBuildInfo:
		case helperipc.OpStartPlan:
		case helperipc.OpVaultShow, opVaultVerify:
		case helperipc.OpControlStatus, helperipc.OpList, helperipc.OpInfo, helperipc.OpLogs, helperipc.OpSecretListTyped, helperipc.OpNetwork, opForwards, opFirewallState, opPeerList, opPolicyScan, helperipc.OpPolicies, helperipc.OpImages, helperipc.OpVaults, helperipc.OpDisks, helperipc.OpGPUs, opStorage, opHost, opReport, opDetails, opDoctor, opProjects:
		default:
			t.Errorf("%s must not be allowed in read-only mode", op)
		}
	}
	m.w = 100
	if !strings.Contains(m.headerLine(100), "READ ONLY") {
		t.Fatal("header does not say read only")
	}
}

func TestSecretsRenderFits(t *testing.T) {
	sgr := regexp.MustCompile("\x1b\\[[0-9;]*m")
	m := secretsModel()
	m.secrets[0].Name = "e\x1b[2Jvil"
	m.color = true
	for _, mode := range []dashMode{modeSecrets, modeSecret, modeInput} {
		m.mode = mode
		for _, size := range [][2]int{{120, 20}, {60, 10}, {30, 8}, {10, 3}} {
			m.w, m.h = size[0], size[1]
			out := sgr.ReplaceAllString(m.render(), "")
			if strings.Count(out, "\n")+1 != max(m.h, 6) {
				t.Errorf("size %v: %d lines", size, strings.Count(out, "\n")+1)
			}
			if strings.ContainsAny(strings.ReplaceAll(out, "\n", ""), "\x07\x1b") {
				t.Errorf("control character on screen: %q", out)
			}
			for _, l := range strings.Split(out, "\n") {
				if utf8.RuneCountInString(l) > max(m.w, 20) {
					t.Errorf("line too wide: %q", l)
				}
			}
		}
	}
	m.mode, m.w, m.h = modeSecrets, 100, 12
	out := sgr.ReplaceAllString(m.render(), "")
	for _, want := range []string{"NAME", "USED BY", "STORAGE", "web, old", "Encrypted", "Not encrypted", "2 secrets"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
}

func TestSecretListResult(t *testing.T) {
	m := testModel()
	m.mode = modeSecrets
	m.result(dashResult{act: app.DashAction{Req: helperipc.Request{Op: helperipc.OpSecretListTyped}},
		resp: &helperipc.Response{Error: "secrets are unavailable on this daemon"}})
	if m.secErr == "" {
		t.Fatal("error not kept")
	}
	m.w, m.h = 80, 10
	if !strings.Contains(m.render(), "unavailable") {
		t.Fatal("error not shown")
	}
	a := m.result(dashResult{act: app.DashAction{Req: helperipc.Request{Op: helperipc.OpSecretSetTyped}, Done: "stored"}, resp: &helperipc.Response{}})
	if a == nil || a.Req.Op != helperipc.OpSecretListTyped {
		t.Fatalf("a stored secret must refresh the list: %+v", a)
	}
}

func TestSecretPageNamesTheSecret(t *testing.T) {
	sgr := regexp.MustCompile("\x1b\\[[0-9;]*m")
	m := secretsModel()
	m.w, m.h = 90, 20
	m.mode = modeSecrets
	press(m, "\r")
	out := sgr.ReplaceAllString(m.render(), "")
	for _, want := range []string{"SECRET gh", "Encrypted", "web", "old", "Change Value"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
	press(m, "j") // another secret without leaving the page
	if out := sgr.ReplaceAllString(m.render(), ""); !strings.Contains(out, "SECRET spare") {
		t.Errorf("did not switch to the next secret:\n%s", out)
	}
	// While typing a new value the page still shows which secret it is for.
	press(m, "e")
	m.in.buf = append(m.in.buf, 'x')
	out = sgr.ReplaceAllString(m.render(), "")
	if !strings.Contains(out, "CHANGE SECRET spare") || !strings.Contains(out, "New value for spare") {
		t.Errorf("replace does not name its secret:\n%s", out)
	}
	press(m, "\x1b")
	press(m, "\x1b")
	if m.mode != modeSecrets {
		t.Fatalf("Esc twice should reach the list: %v", m.mode)
	}
}

func TestConfirmPromptsAreCapitalizedAndDangerIsRed(t *testing.T) {
	m := secretsModel()
	m.set.Theme = themeTerminal
	m.color, m.w, m.h = true, 120, 14
	m.mode = modeSecrets
	press(m, "\r")
	press(m, "d")
	out := m.render()
	if !strings.Contains(out, term.AnsiBold+"\033[91m"+" Remove the secret gh?") {
		t.Errorf("remove prompt is not bold red:\n%q", out)
	}
	if plainOut := regexp.MustCompile("\x1b\\[[0-9;]*m").ReplaceAllString(out, ""); !strings.Contains(plainOut, "SECRET gh") || !strings.Contains(plainOut, "Confirm") {
		t.Errorf("the page behind the question, and its key line, should show:\n%s", plainOut)
	}
	press(m, "n")
	m = testModel()
	m.color, m.w, m.h = true, 120, 14
	press(m, "s")
	if m.promptDanger || !strings.Contains(m.render(), "Stop web?") {
		t.Errorf("a plain stop is not a danger prompt: %q", m.prompt)
	}
	press(m, "n")
	press(m, "S")
	if !m.promptDanger || !strings.HasPrefix(m.prompt, "Force stop") {
		t.Errorf("turning off must be red: %q", m.prompt)
	}
	press(m, "n")
	press(m, "d")
	m.vms[m.sel].State = helperipc.StateStopped
}

// Exercise actual CLI framing and daemon operation handlers over a private Unix
// socket. Installed service/TPM integration remains an operator-host check.
func typedSecretBackend(t *testing.T) *daemon.Daemon {
	t.Helper()
	dir := t.TempDir()
	store, err := daemon.OpenSecrets(filepath.Join(dir, "store"))
	if err != nil {
		t.Fatal(err)
	}
	d := &daemon.Daemon{Secrets: store, VMs: daemon.NewRegistry(), Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	l, err := net.Listen("unix", filepath.Join(dir, "cli.sock"))
	if err != nil {
		t.Fatal(err)
	}
	oldSocket, oldInput := app.DaemonSocket, app.SecretInput
	app.DaemonSocket = l.Addr().String()
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			conn.SetDeadline(time.Now().Add(3 * time.Second))
			var req helperipc.Request
			if proto.ReadMax(conn, daemon.TypeRequest, &req, helperipc.MaxFrame) == nil {
				proto.WriteMax(conn, daemon.TypeResponse, d.DoAs(os.Getuid(), req), helperipc.MaxFrame)
			}
			conn.Close()
		}
	}()
	t.Cleanup(func() { l.Close(); <-done; app.DaemonSocket, app.SecretInput = oldSocket, oldInput })
	return d
}

func typedSecretsModel() *dashModel {
	m := secretsModel()
	s := &m.secrets[1]
	s.Type, s.Revision = credential.APIKey, 4
	return m
}

func TestDashboardTypedMetadataAndHiddenRotation(t *testing.T) {
	m := typedSecretsModel()
	m.mode, m.secSel, m.w, m.h = modeSecret, 1, 100, 22
	for _, want := range []string{"API key", "Version", "4", "Fields", "value", "Not encrypted", "Change Value"} {
		if !strings.Contains(m.render(), want) {
			t.Fatalf("metadata missing %s", want)
		}
	}
	press(m, "eDUMMY-ROTATION")
	if strings.Contains(m.render(), "DUMMY") || strings.Contains(inputLine(m), "DUMMY") {
		t.Fatal("value displayed")
	}
	buf := m.in.buf
	a := press(m, "\r")
	if a == nil || a.Req.Op != helperipc.OpSecretSetTyped || a.Req.Name != "spare" || a.Req.SecretRevision != 4 || a.Req.SecretCreateOnly || a.Req.Credential.Type != credential.APIKey {
		t.Fatal("rotation lost its record type/revision")
	}
	for _, b := range buf {
		if b != 0 {
			t.Fatal("submitted input buffer retained")
		}
	}
	a.DiscardSecretValue()
	if a.Req.Credential != nil {
		t.Fatal("result carries a value")
	}
	for _, msg := range m.msgs {
		if strings.Contains(msg.text, "DUMMY") {
			t.Fatal("value in messages")
		}
	}
}

func TestDashboardNewTypeChoices(t *testing.T) {
	for _, kind := range []credential.Kind{credential.APIKey, credential.Opaque} {
		m := secretsModel()
		m.mode = modeSecrets
		press(m, "nnew-key\r")
		if m.in.step != stepType {
			t.Fatal("type choice skipped")
		}
		if kind == credential.Opaque {
			press(m, "\x1b[B")
		}
		press(m, "\rDUMMY-CREATE")
		a := press(m, "\r")
		if a == nil || a.Req.Credential.Type != kind || !a.Req.SecretCreateOnly || a.Req.SecretRevision != 0 {
			t.Fatal("new typed request has wrong semantics")
		}
	}
}

func TestDashboardRefusesStaleEditsAndWipesInput(t *testing.T) {
	for _, change := range []func(*dashModel){
		func(m *dashModel) { m.secrets[1].Revision++ },
		func(m *dashModel) { m.secrets[1].Type = credential.Opaque },
		func(m *dashModel) { m.secrets[1].OwnerUID++ },
		func(m *dashModel) { m.secrets = m.secrets[:1] },
		func(m *dashModel) { m.secErr = "refresh failed" },
		func(m *dashModel) { m.readOnly = true },
	} {
		m := typedSecretsModel()
		m.mode, m.secSel = modeSecret, 1
		press(m, "eDUMMY-UNSENT")
		buf := m.in.buf
		change(m)
		if a := press(m, "\r"); a != nil {
			t.Fatal("stale/unavailable/read-only edit sent")
		}
		for _, b := range buf {
			if b != 0 {
				t.Fatal("refused value retained")
			}
		}
		if strings.Contains(m.render(), "DUMMY") {
			t.Fatal("refused value displayed")
		}
	}
}

func TestDashboardReadOnlyAndUnsupportedMetadataHaveNoWrites(t *testing.T) {
	m := typedSecretsModel()
	m.readOnly, m.mode = true, modeSecret
	for _, key := range []string{"e", "d"} {
		if a := press(m, key); a != nil || m.mode != modeSecret {
			t.Fatal("read-only offered a change")
		}
	}
	if strings.Contains(m.keyHint(150), "e ") {
		t.Fatal("read-only change in key hint")
	}
	m.readOnly, m.secSel = false, 1
	m.secrets[1].Schema = 99
	if a := press(m, "e"); a != nil || m.mode == modeInput || !m.statusE {
		t.Fatal("unsupported schema was editable")
	}
	m.mode = modeSecrets
	m.result(dashResult{act: app.DashAction{Req: helperipc.Request{Op: helperipc.OpSecretListTyped}}, resp: &helperipc.Response{Error: "unknown operation"}})
	if a := press(m, "n"); a != nil || m.mode == modeInput || m.secErr == "" {
		t.Fatal("failed metadata fell back to a writer")
	}
	if !readOnlyOps[helperipc.OpSecretListTyped] || readOnlyOps[helperipc.OpSecretSetTyped] {
		t.Fatal("bad read-only operations")
	}
}

func TestDashboardOversizeCancellationAndQuitNeverStorePrefix(t *testing.T) {
	for _, end := range []string{"\r", "\x1b", "\x03", "\x04"} {
		m := typedSecretsModel()
		m.mode, m.secSel = modeSecret, 1
		press(m, "e"+strings.Repeat("x", credential.MaxScalarBytes+1))
		buf := m.in.buf
		if a := press(m, end); a != nil || len(m.in.buf) != 0 {
			t.Fatal("oversized/cancelled input sent")
		}
		for _, b := range buf {
			if b != 0 {
				t.Fatal("cancelled bytes retained")
			}
		}
	}
}

func TestDashboardMetadataScrollAndSelectionRefresh(t *testing.T) {
	m := typedSecretsModel()
	m.mode, m.w, m.h = modeSecret, 42, 9
	press(m, "\x1b[F")
	if !strings.Contains(m.render(), "web") {
		t.Fatal("short page cannot reach usage metadata")
	}
	m.setSecrets([]helperipc.TypedSecretInfo{m.secrets[1], m.secrets[0]})
	if m.secrets[m.secSel].Name != "gh" {
		t.Fatal("metadata refresh moved the selected credential")
	}
	press(m, "\x1b[A")
	if m.secTop != 0 {
		t.Fatal("new selection retained previous scroll")
	}
	m.setSecrets(m.secrets[1:])
	if m.mode != modeSecrets || press(m, "e") != nil {
		t.Fatal("removed credential page acted on its neighbor")
	}
}

// Drive the UI state machine through the real framed Unix transport and daemon
// management handlers. This does not claim a real terminal or installed service.
func TestDashboardTypedSecretSocketJourney(t *testing.T) {
	d := typedSecretBackend(t)
	m := testModel()
	m.mode = modeSecrets
	call := func(req helperipc.Request) *helperipc.Response {
		t.Helper()
		r, err := daemon.Call(app.DaemonSocket, req)
		if err != nil {
			t.Fatal("socket call failed", err)
		}
		return r
	}
	refresh := func() {
		m.result(dashResult{act: app.DashAction{Req: helperipc.Request{Op: helperipc.OpSecretListTyped}}, resp: call(helperipc.Request{Op: helperipc.OpSecretListTyped})})
	}
	finish := func(a *app.DashAction, wantError bool) {
		t.Helper()
		if a == nil {
			t.Fatal("UI did not produce an action")
		}
		r := call(a.Req)
		if (r.Error != "") != wantError {
			t.Fatalf("unexpected action result: %s", r.Error)
		}
		a.DiscardSecretValue()
		next := m.result(dashResult{act: *a, resp: r})
		if next == nil || next.Req.Op != helperipc.OpSecretListTyped {
			t.Fatal("change did not refresh typed metadata")
		}
		refresh()
	}
	selectName := func(name string) {
		t.Helper()
		for i, s := range m.secrets {
			if s.Name == name {
				m.secSel, m.mode = i, modeSecret
				return
			}
		}
		t.Fatal("missing credential metadata")
	}
	refresh()
	press(m, "napi\r\rDUMMY-FIRST")
	finish(press(m, "\r"), false)
	selectName("api")
	press(m, "eDUMMY-STALE")
	p, _ := credential.NewScalar(credential.APIKey, "DUMMY-CONCURRENT")
	if r := call(helperipc.Request{Op: helperipc.OpSecretSetTyped, Name: "api", Credential: &p, SecretRevision: 1}); r.Error != "" {
		t.Fatal(r.Error)
	}
	finish(press(m, "\r"), true) // no metadata refresh before save: the daemon CAS must refuse
	if got, _ := d.Secrets.Get("api", os.Getuid()); got != "DUMMY-CONCURRENT" {
		t.Fatal("stale rotation overwrote the current value")
	}
	selectName("api")
	press(m, "eDUMMY-ROTATED")
	finish(press(m, "\r"), false)
	if got, _ := d.Secrets.Get("api", os.Getuid()); got != "DUMMY-ROTATED" {
		t.Fatal("rotation lost the replacement")
	}
	m.mode = modeSecrets
	press(m, "ncollision\r\rDUMMY-NEW")
	if r := call(helperipc.Request{Op: helperipc.OpSecretSetTyped, Name: "collision", Credential: &p}); r.Error != "" {
		t.Fatal(r.Error)
	}
	finish(press(m, "\r"), true)
	if got, _ := d.Secrets.Get("collision", os.Getuid()); got != "DUMMY-CONCURRENT" {
		t.Fatal("new form overwrote an existing record")
	}
	var messages []string
	for _, msg := range m.msgs {
		messages = append(messages, msg.text)
	}
	state, _ := json.Marshal(messages)
	if strings.Contains(m.render()+string(state), "DUMMY") {
		t.Fatal("journey disclosed credential input")
	}
}
