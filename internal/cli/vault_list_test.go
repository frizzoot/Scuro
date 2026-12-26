package cli

import (
	"bytes"
	"strings"
	"testing"

	"scuro/internal/helperipc"
)

// A record that cannot be read is a warning under the table, so a long
// message never pushes the name and the other columns out of the table.
// The helper's entry for records a user may not name has no row.
func TestWriteVaultsUnreadable(t *testing.T) {
	var out, errb bytes.Buffer
	n := writeVaults(&out, &errb, []helperipc.VaultInfo{
		{OwnerUID: -1, Error: "Some vault records cannot be read. The host administrator can check them with sudo scuro vault ls"},
		{Name: "broken", OwnerUID: -1, Error: "The vault record cannot be read; preserve its files and inspect it before taking action"},
		{Name: "debian", MiB: 6144, OwnerUID: 1000},
	})
	if n != 2 {
		t.Errorf("listed %d vaults, want 2", n)
	}
	rows := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(rows) != 3 || !strings.HasPrefix(rows[1], "broken") || !strings.Contains(rows[1], "Needs attention") || !strings.HasPrefix(rows[2], "debian") {
		t.Errorf("table:\n%s", out.String())
	}
	for _, want := range []string{"Warning: Some vault records cannot be read.", "Warning: Vault broken: The vault record cannot be read"} {
		if !strings.Contains(errb.String(), want) {
			t.Errorf("warnings lack %q:\n%s", want, errb.String())
		}
	}
	out.Reset()
	errb.Reset()
	if n := writeVaults(&out, &errb, []helperipc.VaultInfo{{OwnerUID: -1, Error: "Some vault records cannot be read"}}); n != 0 || out.Len() != 0 {
		t.Errorf("only unnamed records: %d %q", n, out.String())
	}
}

// A folder above vault storage that others may write gets the command that
// fixes it; other errors get no hint.
func TestStorageOwnerHint(t *testing.T) {
	for msg, want := range map[string]string{
		"helper: vault: /mnt/wd2tbnvme is writable by group or others. Every folder above vault storage must belong to root and be writable only by root": "Run sudo chown root:root /mnt/wd2tbnvme && sudo chmod go-w /mnt/wd2tbnvme, then try again",
		"vault: /mnt/my drive does not belong to root. Every folder above vault storage must belong to root and be writable only by root":                 "Run sudo chown root:root '/mnt/my drive' && sudo chmod go-w '/mnt/my drive', then try again",
		"vault: expected a separate filesystem at /mnt/x. Check the drive or specify its mount point with -mount":                                         "",
	} {
		if got := storageOwnerHint(msg); got != want {
			t.Errorf("%q: got %q, want %q", msg, got, want)
		}
	}
}
