package cli

import (
	"errors"
	"io"
	"slices"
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

// Without the addresses, the list is still complete. It says what is missing.
func TestForwardListWithoutAddresses(t *testing.T) {
	defer func(old func() ([]app.ForwardRow, error)) { listForwards = old }(listForwards)
	listForwards = func() ([]app.ForwardRow, error) {
		return []app.ForwardRow{{Unit: "scuro-forward-web-80.service", Name: "web", Port: "80", State: "active/running", Listen: "-", Key: "-"}}, app.ErrForwardAddresses{Err: errors.New("no answer")}
	}
	for _, asJSON := range []bool{false, true} {
		var out, errs strings.Builder
		rc := forwardList(asJSON, &out, &errs)
		if rc != 0 || !strings.Contains(out.String(), "web") || errs.String() != "Warning: The addresses and keys of the forwards could not be read: no answer\n" {
			t.Errorf("status %d, %q, %q", rc, out.String(), errs.String())
		}
	}
}

// The report counts these forwards and names the part that it could not read.
func TestReportWithoutForwardAddresses(t *testing.T) {
	d := reportTestDeps()
	list := d.Forwards
	d.Forwards = func() ([]app.ForwardRow, error) {
		rows, _ := list()
		return rows, app.ErrForwardAddresses{Err: errors.New("no answer")}
	}
	r, err := app.ReadReport(d)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Forwards) != 3 || !slices.Contains(r.Missing, "Forward addresses not included: no answer") {
		t.Errorf("%d forwards, missing %q", len(r.Forwards), r.Missing)
	}
	for _, l := range app.ReportSummary(r) {
		if l.Resource == "Forwards" && (l.Count != 3 || !l.Complete) {
			t.Errorf("%+v", l)
		}
	}
}
