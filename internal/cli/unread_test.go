package cli

import (
	"bytes"
	"strings"
	"testing"

	"scuro/internal/app"
	"scuro/internal/helperipc"
)

// A list names what it lacks. An empty list never says that there is nothing
// when something cannot be used.
func TestListsNameWhatCannotBeUsed(t *testing.T) {
	const problem = "the saved definition of web cannot be used: it is probably from a newer version of Scuro"
	const secret = "secret web cannot be used: it is probably from a newer version of Scuro"
	scriptedDaemonLists(t, func(r helperipc.Request) helperipc.Response {
		switch {
		case r.Op == helperipc.OpList && r.All:
			return helperipc.Response{Unread: []helperipc.Unread{{Name: "web", Problem: problem}}}
		case r.Op == helperipc.OpSecretListTyped:
			return helperipc.Response{Unread: []helperipc.Unread{{Name: "web", Problem: secret}}}
		}
		return helperipc.Response{}
	}, true)
	for _, c := range []struct{ command, want string }{
		{"ps -a", "The saved definition of web"}, {"ps -a -json", "The saved definition of web"},
		{"secret ls", "Secret web"}, {"secret ls -json", "Secret web"},
	} {
		var out, errs bytes.Buffer
		rc := run(strings.Fields(c.command), &out, &errs)
		if rc != 0 || !strings.HasPrefix(errs.String(), "Warning: "+c.want) || strings.Count(errs.String(), "\n") != 1 || strings.Contains(errs.String(), "No ") {
			t.Errorf("%s: status %d\n%s%s", c.command, rc, out.String(), errs.String())
		}
	}
}

func TestReportNamesWhatCannotBeUsed(t *testing.T) {
	d := reportTestDeps()
	base := d.Be
	d.Be = func(r helperipc.Request) (*helperipc.Response, error) {
		resp, err := base(r)
		if err == nil && (r.Op == helperipc.OpList || r.Op == helperipc.OpSecretListTyped) {
			now := *resp
			now.Unread = []helperipc.Unread{{Name: "old", Problem: "old cannot be used"}}
			resp = &now
		}
		return resp, err
	}
	data, err := app.ReadReport(d)
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range app.ReportSummary(data) {
		if partly := l.Resource == "Machines" || l.Resource == "Secrets"; l.Complete == partly || partly && l.Problem != "old cannot be used" {
			t.Errorf("the row %+v", l)
		}
	}
	if got := strings.Join(data.Missing, "\n"); !strings.Contains(got, "Machines not all included: old cannot be used") || !strings.Contains(got, "Secrets not all included") {
		t.Errorf("missing:\n%s", got)
	}
	// Its vault is not one without a VM, which someone would remove.
	if vm, _ := app.VMColumn(data.VMs, data.UnreadVMs, "old"); vm != "Cannot be used" {
		t.Errorf("the VM of the vault is %q", vm)
	}
}
