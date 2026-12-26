package dashboard

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"scuro/internal/app"
	"scuro/internal/credential"
	"scuro/internal/daemon"
	"scuro/internal/helperipc"
)

func TestDashboardLoginFormSavesBothFieldsAndCancels(t *testing.T) {
	d := typedSecretBackend(t)
	m := testModel()
	m.mode = modeSecrets
	m.setSecrets(nil)
	press(m, "nservice\r\x1b[B\x1b[B\r")
	if m.in.kind != credential.UsernamePassword || m.in.step != stepUsername {
		t.Fatal("Login did not ask for username")
	}
	press(m, "sample-user")
	if !strings.Contains(inputLine(m), "sample-user") {
		t.Fatal("username is not visible while entering")
	}
	press(m, "\rDUMMY-LOGIN-PASSWORD")
	if strings.Contains(m.render(), "DUMMY-LOGIN-PASSWORD") {
		t.Fatal("password shown")
	}
	username, password := m.in.username, m.in.buf
	a := press(m, "\r")
	if a == nil || !a.Req.SecretCreateOnly || a.Req.Credential.Fields.Username != "sample-user" || a.Req.Credential.Fields.Password != "DUMMY-LOGIN-PASSWORD" {
		t.Fatal("form did not produce one complete pair")
	}
	for _, b := range append(username, password...) {
		if b != 0 {
			t.Fatal("input buffer retained")
		}
	}
	r, err := daemon.Call(app.DaemonSocket, a.Req)
	if err != nil || r.Error != "" {
		t.Fatal("pair save failed")
	}
	a.DiscardSecretValue()
	m.result(dashResult{act: *a, resp: r})
	meta, _ := daemon.Call(app.DaemonSocket, helperipc.Request{Op: helperipc.OpSecretListTyped})
	m.setSecrets(meta.TypedSecrets)
	if m.secrets[m.secSel].Name != "service" {
		t.Fatal("new secret was not selected")
	}
	m.mode = modeSecret
	press(m, "enew-user\rUNSAVED-PASSWORD")
	username, password = m.in.username, m.in.buf
	press(m, "\x1b")
	for _, b := range append(username, password...) {
		if b != 0 {
			t.Fatal("cancelled pair retained")
		}
	}
	auth, _ := d.Secrets.ResolveBasic("service", os.Getuid())
	if auth.Username != "sample-user" || auth.Password != "DUMMY-LOGIN-PASSWORD" {
		t.Fatal("cancel changed half the pair")
	}
	encoded, _ := json.Marshal(meta.TypedSecrets)
	if strings.Contains(m.render()+string(encoded), "sample-user") || strings.Contains(m.render()+string(encoded), "DUMMY-LOGIN") {
		t.Fatal("stored values displayed in metadata")
	}
}
