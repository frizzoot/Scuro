package cli

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"scuro/internal/app"
	"scuro/internal/helperipc"
	"scuro/internal/policy"
)

func hasReviewRow(rows [][2]string, label, value string) bool {
	return slices.Contains(rows, [2]string{label, value})
}

// The review of a removal names what goes and what stays, and a list that
// could not be read is Unknown, never None.
func TestRemovalReview(t *testing.T) {
	facts := app.RemovalFacts{
		VMs:      []helperipc.VMInfo{{Name: "demo", Label: "Demo Box", Image: "debian", State: helperipc.StateStopped}},
		Vaults:   []helperipc.VaultInfo{{Name: "demo", MiB: 2048}, {Name: "other", MiB: 64}},
		Projects: []app.ProjectResult{{Name: "lab", Members: []app.MemberState{{Name: "demo", Kind: "vm"}}}, {Name: "app"}},
		Net: []helperipc.VMNet{{Name: "web", Routes: []helperipc.NetRoute{{To: "demo", Port: 22}, {To: "api", Port: 80}}},
			{Name: "db", Listen: []helperipc.NetListen{{Port: 5432, From: []string{"demo", "api"}}}}, {Name: "demo", Routes: []helperipc.NetRoute{{To: "web", Port: 1}}}},
	}
	r := app.ReviewRemoval("demo", facts)
	rows := r.Rows()
	for _, want := range [][2]string{{"Label", "Demo Box"}, {"Hostname", "demo"}, {"Image", "debian"}, {"Definition", "Removal includes the saved policy"},
		{"Projects", "Remove VM membership from lab"}, {"Vault", "Kept, 2 GiB"}, {"Disk", "Unknown. The list could not be read"},
		{"Rules That Stay", "2 rules on other VMs name it: web → demo:22, outgoing rule on web; demo → db:5432, caller rule on db"}} {
		if !hasReviewRow(rows, want[0], want[1]) {
			t.Errorf("no row %v in %v", want, rows)
		}
	}
	notes := strings.Join(r.Notes(), "\n")
	if !strings.Contains(notes, "scuro policy save @demo FILE") || !strings.Contains(notes, "-reuse-vault") || strings.Contains(notes, "-reuse-disk") ||
		!strings.Contains(notes, "Network › Routes") {
		t.Errorf("notes:\n%s", notes)
	}
	b, _ := json.Marshal(r.JSON())
	var got struct {
		DryRun   bool `json:"dry_run"`
		Label    string
		Projects []string
		Vault    *struct{ MiB int }
		Unknown  []string
		Stays    []string `json:"rules_that_stay"`
	}
	if err := json.Unmarshal(b, &got); err != nil || !got.DryRun || got.Label != "Demo Box" || got.Vault == nil || got.Vault.MiB != 2048 ||
		!slices.Equal(got.Projects, []string{"lab"}) || !slices.Equal(got.Unknown, []string{"disks"}) || len(got.Stays) != 2 {
		t.Errorf("JSON %s", b)
	}
	// Nothing kept: no notes. Projects not read: Unknown.
	facts.Vaults, facts.Disks, facts.Projects, facts.Net = []helperipc.VaultInfo{}, []helperipc.DiskInfo{{Name: "demo", Ephemeral: true}}, nil, nil
	r = app.ReviewRemoval("demo", facts)
	if r.KeepsStorage() || r.Notes() != nil || !hasReviewRow(r.Rows(), "Vault", "None") || !hasReviewRow(r.Rows(), "Disk", "None") ||
		!hasReviewRow(r.Rows(), "Projects", "Unknown. A project could not be read") ||
		!hasReviewRow(r.Rows(), "Rules That Stay", "Unknown. The network rules could not be read") {
		t.Errorf("rows %v notes %v", r.Rows(), r.Notes())
	}
}

// rm -dry-run shows the review and removes nothing.
func TestRemoveDryRun(t *testing.T) {
	ops := scriptedDaemon(t, func(req helperipc.Request) helperipc.Response {
		if req.Op == helperipc.OpVaults {
			return helperipc.Response{Vaults: []helperipc.VaultInfo{{Name: "demo", MiB: 1024}}}
		}
		return helperipc.Response{}
	})
	var out, errs bytes.Buffer
	// The test daemon lists no saved VM, so the removal would be refused.
	rc := run([]string{"rm", "-dry-run", "demo"}, &out, &errs)
	if rc != 1 || !strings.Contains(out.String(), "Removal of demo") || !strings.Contains(out.String(), "Kept, 1 GiB") ||
		!strings.Contains(out.String(), "Nothing was removed") || !strings.Contains(errs.String(), "No saved VM has the hostname demo") {
		t.Fatalf("rc %d\n%s%s", rc, &out, &errs)
	}
	out.Reset()
	if rc := run([]string{"rm", "-json", "-dry-run", "demo"}, &out, &errs); rc != 1 || !strings.Contains(out.String(), `"dry_run": true`) {
		t.Fatalf("rc %d\n%s", rc, &out)
	}
	if slices.Contains(ops(), helperipc.OpRemove) {
		t.Fatalf("a dry run removed: %v", ops())
	}
}

// Leaving a project changes no policy: the review lists what stays open,
// on both sides or on the member's side only, and what cannot be checked.
func TestMemberReview(t *testing.T) {
	r := app.ProjectResult{Name: "lab", Path: "/p/lab/scuro.json", Members: []app.MemberState{{Name: "api", Kind: "vm"}, {Name: "db", Kind: "vm"}},
		Checks: []app.AccessCheck{
			{Check: app.CheckRoute, From: "api", To: "db", Port: 5432, Found: app.CheckAgreed},
			{Check: app.CheckRoute, From: "api", To: "backup", Port: 22, Found: app.FoundOutside},
			{Check: app.CheckRoute, From: "web", To: "api", Port: 8080, Found: app.CheckUnknown},
			{Check: app.CheckRoute, From: "db", To: "cache", Port: 6379, Found: app.CheckAgreed},
			{Check: app.CheckRoute, From: "api", To: "db", Port: 9000, Found: app.FoundNone},
			{Check: app.CheckHostExec, From: policy.PeerHost, To: "api", Found: app.FoundOn},
		}}
	index := []app.ProjectResult{r, {Name: "app", Path: "/p/app/scuro.json", Members: []app.MemberState{{Name: "api", Kind: "vm"}}}}
	v := app.ReviewMember(r, "api", index, nil)
	rows := v.Rows()
	for _, want := range [][2]string{
		{"Still Allowed", "api to db on port 5432, by both policies"},
		{"Still Allowed", "api to backup on port 22, member side only"},
		{"Host Commands", "Still allowed by its policy"},
		{"Unknown", "web to api on port 8080: a policy cannot be read"},
		{"Also In", "app"},
	} {
		if !hasReviewRow(rows, want[0], want[1]) {
			t.Errorf("no row %v in %v", want, rows)
		}
	}
	if len(rows) != 5 || !v.Remains() || !strings.Contains(v.Summary(), "2 connections stay allowed") {
		t.Errorf("rows %v summary %q", rows, v.Summary())
	}
	// A member with nothing open leaves without a question.
	v = app.ReviewMember(r, "db", []app.ProjectResult{r}, nil)
	v.Both = slices.DeleteFunc(v.Both, func(route policy.ProjectRoute) bool { return true })
	if v.Remains() || len(v.Rows()) != 0 {
		t.Errorf("nothing stays: %+v", v)
	}
}

// A malformed removal fails the same way with and without -json, preview or
// not: usage on standard error, nothing on standard output, exit 2, and no
// request to the daemon beyond the lookup of a VM operand.
func TestRemoveRejectsMalformedArguments(t *testing.T) {
	ops := scriptedDaemon(t, func(helperipc.Request) helperipc.Response { return helperipc.Response{} })
	for _, args := range [][]string{
		{"-dry-run"},
		{"-dry-run", "@one", "@two"},
		{"-dry-run", "-misspelled", "@one"},
		{"-dry-run", "-instance"},
		{"@one", "@two"},
		{"-misspelled", "@one"},
	} {
		for _, asJSON := range []bool{false, true} {
			argv := append([]string{"rm"}, args...)
			if asJSON {
				argv = append([]string{"rm", "-json"}, args...)
			}
			var out, errs bytes.Buffer
			if rc := run(argv, &out, &errs); rc != 2 || out.Len() != 0 || !strings.Contains(errs.String(), "Usage:") {
				t.Errorf("%q: exit %d\nstdout: %s\nstderr: %s", argv, rc, &out, &errs)
			}
		}
	}
	if got := ops(); len(got) != 0 {
		t.Fatalf("malformed removals sent %v", got)
	}
}

// A valid JSON preview names the VM by its hostname, whether it was given
// as @HOSTNAME or as a label with spaces.
func TestRemoveDryRunJSONResolvesTheVM(t *testing.T) {
	ops := scriptedDaemonLists(t, func(req helperipc.Request) helperipc.Response {
		if req.Op == helperipc.OpList {
			return helperipc.Response{VMs: []helperipc.VMInfo{{Name: "one", Label: "Web Server", State: helperipc.StateStopped}}}
		}
		return helperipc.Response{}
	}, true)
	for _, operand := range []string{"@one", "Web Server"} {
		var out, errs bytes.Buffer
		if rc := run([]string{"rm", "-dry-run", "-json", operand}, &out, &errs); rc != 0 {
			t.Fatalf("%s: exit %d\n%s%s", operand, rc, &out, &errs)
		}
		var got struct {
			Name   string
			DryRun bool `json:"dry_run"`
		}
		if err := json.Unmarshal(out.Bytes(), &got); err != nil || got.Name != "one" || !got.DryRun {
			t.Errorf("%s: %s", operand, &out)
		}
	}
	if slices.Contains(ops(), helperipc.OpRemove) {
		t.Fatalf("a dry run removed: %v", ops())
	}
}

// Every spelling of -dry-run gives the same JSON review, with dry_run true,
// and sends no removal.
func TestRemoveDryRunJSONSpellings(t *testing.T) {
	ops := scriptedDaemonLists(t, func(req helperipc.Request) helperipc.Response {
		switch req.Op {
		case helperipc.OpList:
			return helperipc.Response{VMs: []helperipc.VMInfo{{Name: "demo", State: helperipc.StateStopped}}}
		case helperipc.OpVaults:
			return helperipc.Response{Vaults: []helperipc.VaultInfo{{Name: "demo", MiB: 1024}}}
		}
		return helperipc.Response{}
	}, true)
	var first string
	for _, flag := range []string{"-dry-run", "--dry-run", "-dry-run=true", "--dry-run=true", "-dry-run=1"} {
		for _, args := range [][]string{{"rm", flag, "-json", "@demo"}, {"rm", "--json", "@demo", flag}} {
			var out, errs bytes.Buffer
			if rc := run(args, &out, &errs); rc != 0 {
				t.Fatalf("%q: exit %d\n%s%s", args, rc, &out, &errs)
			}
			var got map[string]any
			if err := json.Unmarshal(out.Bytes(), &got); err != nil || got["dry_run"] != true || got["vault"] == nil {
				t.Fatalf("%q: %s", args, &out)
			}
			if first == "" {
				first = out.String()
			} else if out.String() != first {
				t.Errorf("%q: review differs:\n%s\nwant:\n%s", args, &out, first)
			}
		}
	}
	if slices.Contains(ops(), helperipc.OpRemove) {
		t.Fatalf("a dry run removed: %v", ops())
	}
}

// A7: the preview's verdict and exit status tell an eligible target from
// a refused one and from a review that could not read the VM list, and an
// -instance or -definition given to the preview is checked, not dropped.
func TestRemoveDryRunVerdicts(t *testing.T) {
	stopped := helperipc.VMInfo{Name: "demo", State: helperipc.StateStopped, Definition: "d1", LastInstance: "i1"}
	running := helperipc.VMInfo{Name: "demo", State: helperipc.StateRunning, Definition: "d1", Instance: "i1"}
	for _, c := range []struct {
		name    string
		vms     []helperipc.VMInfo
		listErr string
		args    []string
		rc      int
		verdict string
	}{
		{"offline", nil, "the daemon is not running", nil, 1, app.RemovalUnknown},
		{"missing definition", []helperipc.VMInfo{}, "", nil, 1, app.RemovalRefused},
		{"running VM", []helperipc.VMInfo{running}, "", nil, 1, app.RemovalRefused},
		{"stopped VM", []helperipc.VMInfo{stopped}, "", nil, 0, app.RemovalEligible},
		{"same instance", []helperipc.VMInfo{stopped}, "", []string{"-instance", "i1"}, 0, app.RemovalEligible},
		{"stale instance", []helperipc.VMInfo{stopped}, "", []string{"-instance", "i0"}, 1, app.RemovalRefused},
		{"replaced definition", []helperipc.VMInfo{stopped}, "", []string{"-definition", "d0"}, 1, app.RemovalRefused},
	} {
		t.Run(c.name, func(t *testing.T) {
			ops := scriptedDaemonLists(t, func(req helperipc.Request) helperipc.Response {
				if req.Op == helperipc.OpList {
					if c.listErr != "" {
						return helperipc.Response{Error: c.listErr}
					}
					return helperipc.Response{VMs: c.vms}
				}
				return helperipc.Response{}
			}, true)
			var out, errs bytes.Buffer
			args := append(append([]string{"rm", "-json", "-dry-run"}, c.args...), "@demo")
			rc := run(args, &out, &errs)
			var got map[string]any
			if err := json.Unmarshal(out.Bytes(), &got); err != nil || rc != c.rc || got["verdict"] != c.verdict {
				t.Fatalf("rc %d %v\n%s%s", rc, err, &out, &errs)
			}
			if len(c.args) == 2 && got["checked_"+c.args[0][1:]] != c.args[1] {
				t.Errorf("the checked identity is not in the review: %s", &out)
			}
			if slices.Contains(ops(), helperipc.OpRemove) {
				t.Fatalf("a dry run removed: %v", ops())
			}
		})
	}
}

// A7: rm -y -definition removes only the reviewed definition.
func TestRemoveBindsToTheReviewedDefinition(t *testing.T) {
	var sent helperipc.Request
	scriptedDaemon(t, func(req helperipc.Request) helperipc.Response {
		if req.Op == helperipc.OpRemove {
			sent = req
		}
		return helperipc.Response{}
	})
	var out, errs bytes.Buffer
	if rc := run([]string{"rm", "-y", "-definition", "d1", "demo"}, &out, &errs); rc != 0 || sent.ExpectedDefinition != "d1" {
		t.Fatalf("rc %d %+v\n%s", rc, sent, &errs)
	}
}

// rename -definition changes the label of only that definition. An option
// without an ID sends nothing, because the check would be missing.
func TestRenameBindsToTheDefinition(t *testing.T) {
	var sent []helperipc.Request
	scriptedDaemon(t, func(req helperipc.Request) helperipc.Response {
		if req.Op != helperipc.OpLabel {
			return helperipc.Response{VMs: []helperipc.VMInfo{{Name: "demo", Label: "Demo"}}}
		}
		sent = append(sent, req)
		if req.ExpectedDefinition == "d0" {
			return helperipc.Response{Error: "the saved VM demo was replaced by another definition. Nothing was changed"}
		}
		return helperipc.Response{VMs: []helperipc.VMInfo{{Name: req.Name, Label: req.Label}}}
	})
	for _, c := range []struct {
		args       []string
		rc         int
		definition string
	}{
		{[]string{"rename", "-definition", "d1", "-json", "@demo", "New Name"}, 0, "d1"},
		{[]string{"rename", "-json", "-definition=d1", "@demo", "New Name"}, 0, "d1"},
		{[]string{"rename", "-definition", "d1", "--", "@demo", "New Name"}, 0, "d1"},
		{[]string{"rename", "@demo", "-New Name"}, 0, ""},
		{[]string{"rename", "-definition", "d0", "@demo", "New Name"}, 1, "d0"},
	} {
		sent = nil
		var out, errs bytes.Buffer
		if rc := run(c.args, &out, &errs); rc != c.rc || len(sent) != 1 || sent[0].ExpectedDefinition != c.definition || sent[0].Label != c.args[len(c.args)-1] {
			t.Errorf("%q: rc %d %+v\n%s", c.args, rc, sent, &errs)
		}
	}
	for _, args := range [][]string{{"rename", "-definition", "", "@demo", "New Name"}, {"rename", "-definition", "d1", "@demo"}} {
		sent = nil
		var out, errs bytes.Buffer
		if rc := run(args, &out, &errs); rc != 2 || len(sent) != 0 {
			t.Errorf("%q: rc %d %+v\n%s", args, rc, sent, &errs)
		}
	}
}
