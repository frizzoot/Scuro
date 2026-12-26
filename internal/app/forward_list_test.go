package app

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// fakeSystemctl replaces systemctl with a shell script.
func fakeSystemctl(t *testing.T, script string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "systemctl")
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"+script+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	old := systemctl
	systemctl = path
	t.Cleanup(func() { systemctl = old })
}

func TestForwardListSaysWhyItFailed(t *testing.T) {
	noSession := ErrNoUserSession.Error()
	for script, want := range map[string]string{
		// Ubuntu 24.04, without XDG_RUNTIME_DIR and with the one of another login.
		`echo "Failed to connect to bus: No medium found" >&2; exit 1`:           noSession,
		`echo "Failed to connect to bus: No such file or directory" >&2; exit 1`: noSession,
		// Newer and older versions.
		`echo "Failed to connect to user scope bus via local transport: Permission denied" >&2; exit 1`:             noSession,
		`echo "Failed to connect to bus: \$DBUS_SESSION_BUS_ADDRESS and \$XDG_RUNTIME_DIR not defined" >&2; exit 1`: noSession,
		`printf 'Failed to list units: Access denied\nMore text\n' >&2; exit 1`:                                     "Failed to list units: Access denied",
		`exit 3`: "systemctl failed: exit status 3",
		`[ "$LC_ALL" = C ] && [ "$1" = --user ] && [ "$2" = list-units ] || exit 9`: "",
	} {
		fakeSystemctl(t, script)
		rows, err := ListForwards()
		got := ""
		if err != nil {
			got = err.Error()
		}
		if got != want || len(rows) != 0 {
			t.Errorf("%s\ngives %d rows and %q, want %q", script, len(rows), got, want)
		}
	}

	systemctl = filepath.Join(t.TempDir(), "missing")
	if _, err := ListForwards(); err == nil || err.Error() != "systemctl is not installed" {
		t.Errorf("without systemctl: %v", err)
	}
}

func TestForwardListWaitsNotTooLong(t *testing.T) {
	fakeSystemctl(t, "exec sleep 60")
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if _, err := ListForwardUnits(ctx); err == nil || !strings.Contains(err.Error(), "does not answer") {
		t.Errorf("a session that hangs: %v", err)
	}
}

func TestForwardListKeepsRowsWithoutTheirAddresses(t *testing.T) {
	fakeSystemctl(t, `[ "$2" = list-units ] || { echo "Failed to get properties: Access denied" >&2; exit 1; }
echo "scuro-forward-web-80.service loaded active running Scuro forward"`)
	const want = "the addresses and keys of the forwards could not be read: Failed to get properties: Access denied"
	if rows, err := ListForwards(); !OnlyAddressesMissing(err) || err.Error() != want || len(rows) != 1 || rows[0].Name != "web" || rows[0].Listen != "-" {
		t.Errorf("%+v, %v", rows, err)
	}
}
