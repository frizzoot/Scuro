package app

import (
	"testing"

	"scuro/internal/term"
)

// The daemon can still run v0.1.0-alpha.4 after an update of the command.
func TestRecoveryStyle(t *testing.T) {
	for text, want := range map[string]string{
		"The network was reconnected after a restart of the daemon": term.AnsiDim,
		"Reconnected after daemon restart":                          term.AnsiDim,
		"The network was reconnected after a restart of the daemon. The used byte budget is unknown, so limited traffic is blocked": term.AnsiYellow,
		"The owner of this VM is not known": term.AnsiYellow,
	} {
		if got := RecoveryStyle(text); got != want {
			t.Errorf("%s: color %q, want %q", text, got, want)
		}
	}
}
