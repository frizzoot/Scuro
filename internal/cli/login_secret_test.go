package cli

import (
	"os"
	"strings"
	"testing"
)

func TestLoginSecretCLIJSONAndGeneralNames(t *testing.T) {
	d := typedSecretBackend(t)
	input := `{"schema":1,"type":"username_password","fields":{"username":"sample-user","password":"DUMMY-PASSWORD"}}`
	if code, _, errb := secretInvocation([]string{"set", "service", "-json", "-"}, input); code != 0 {
		t.Fatal(errb)
	}
	auth, err := d.Secrets.ResolveBasic("service", os.Getuid())
	if err != nil || auth.Username != "sample-user" || auth.Password != "DUMMY-PASSWORD" {
		t.Fatal("CLI lost pair fields")
	}
	_, out, _ := secretInvocation([]string{"ls", "-typed"}, "")
	if !strings.Contains(out, "Login") || strings.Contains(out, "DUMMY") || strings.Contains(out, "sample-user") {
		t.Fatal("unfriendly label or plaintext values in list")
	}
	for _, kind := range []string{"general", "opaque"} {
		if code, _, errb := secretInvocation([]string{"set", kind, "-type", kind}, "DUMMY-VALUE"); code != 0 {
			t.Fatal(errb)
		}
	}
	_, out, _ = secretInvocation([]string{"ls", "-typed"}, "")
	if !strings.Contains(out, "General") {
		t.Fatal("General label missing")
	}
	if code, _, _ := secretInvocation([]string{"set", "no-pair", "-type", "login"}, "not-json"); code == 0 {
		t.Fatal("a single stdin value became a pair")
	}
}
