package cli

import (
	"bytes"
	"strings"
	"testing"

	"scuro/internal/app"
)

// A policy name that no policy directory has is never read as a VM: the
// error names the command for each.
func TestPolicyShowMissingName(t *testing.T) {
	oldSys := app.SystemPolicyDir
	app.SystemPolicyDir = t.TempDir()
	t.Cleanup(func() { app.SystemPolicyDir = oldSys })
	t.Setenv("HOME", t.TempDir())
	t.Setenv("SCURO_POLICY_PATH", t.TempDir())
	t.Chdir(t.TempDir())
	for _, args := range [][]string{{"policy", "show", "debian"}, {"policy", "show", "-json", "debian"}} {
		var out, errb bytes.Buffer
		if rc := run(args, &out, &errb); rc != 1 {
			t.Fatalf("%v: exit %d\n%s", args, rc, errb.String())
		}
		if !strings.Contains(errb.String(), "Hint: To see the rules of a VM, run scuro info VM. To see those of a policy file, run scuro policy show FILE") {
			t.Errorf("%v:\n%s", args, errb.String())
		}
	}
}
