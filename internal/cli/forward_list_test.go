package cli

import (
	"errors"
	"io"
	"strings"
	"testing"

	"scuro/internal/app"
)

func TestForwardListHint(t *testing.T) {
	defer func(old func() ([]app.ForwardRow, error)) { listForwards = old }(listForwards)
	for want, err := range map[string]error{
		"no systemd user session\n    Hint: Log in directly, not with su or sudo\n":    app.ErrNoUserSession,
		"does not answer\n    Hint: Check the user session: systemctl --user status\n": errors.New("it does not answer"),
	} {
		listForwards = func() ([]app.ForwardRow, error) { return nil, err }
		var out strings.Builder
		if rc := forwardList(true, io.Discard, &out); rc != 1 || !strings.HasSuffix(out.String(), want) {
			t.Errorf("status %d and %q, want %q", rc, out.String(), want)
		}
	}
}
