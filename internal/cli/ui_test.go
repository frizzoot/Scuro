package cli

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"scuro/internal/helperipc"
	"scuro/internal/policy"
	"scuro/internal/term"
)

func TestUiRowsAlign(t *testing.T) {
	var b bytes.Buffer
	term.UIRows(&b, [2]string{"Key file", "/tmp/key"}, [2]string{"Port", "22"})
	want := "    Key file  /tmp/key\n    Port      22\n"
	if b.String() != want {
		t.Fatalf("got %q", b.String())
	}
}

func TestTidyDropsOneFullStop(t *testing.T) {
	for in, want := range map[string]string{"Nothing removed.": "Nothing removed", "Working...": "Working...", "scuro ps": "scuro ps"} {
		if got := term.Tidy(in); got != want {
			t.Errorf("tidy(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestErrTextAndHints(t *testing.T) {
	_, err := os.Lstat("/nonexistent/scuro-test")
	if got := term.ErrText(err); got != "cannot access /nonexistent/scuro-test: not found" {
		t.Errorf("errText = %q", got)
	}
	if got := term.ErrText(errors.New("plain")); got != "plain" {
		t.Errorf("errText = %q", got)
	}
	if h := opHint(helperipc.Request{Op: helperipc.OpVaultUpgrade, Name: "db"}, "Db is not a saved VM. The vault upgrade needs its policy"); !strings.Contains(h, "scuro vault upgrade -policy FILE db") {
		t.Fatal(h)
	}
	if h := opHint(helperipc.Request{Op: helperipc.OpCreate}, "A vault or imported disk of an earlier VM uses the hostname db"); !strings.Contains(h, "-reuse-vault") {
		t.Fatal(h)
	}
	if h := opHint(helperipc.Request{Op: helperipc.OpStart}, "image clone is not installed"); h != "List installed images: scuro image ls" {
		t.Errorf("hint = %q", h)
	}
	var b bytes.Buffer
	term.UIErr(&b, "x", "")
	if b.String() != "Error: X\n" {
		t.Errorf("empty hint printed: %q", b.String())
	}
}

func TestHintAlignsWithNotes(t *testing.T) {
	var b bytes.Buffer
	term.UIErr(&b, "bad", "fix it")
	term.UINote(&b, "detail")
	want := "Error: Bad\n    Hint: Fix it\n    Detail\n"
	if b.String() != want {
		t.Fatalf("got %q", b.String())
	}
}

func TestApplyRows(t *testing.T) {
	got := applyRows(&helperipc.ApplyResult{Live: true, Closed: 2, Changes: []string{"+ egress example.com:443", "- egress old.example:443", "~ saved policy", "~ host commands and file copy on"}})
	want := [][2]string{{"Added", "egress example.com:443"}, {"Removed", "egress old.example:443"}, {"Changed", "saved policy"}, {"Changed", "host commands and file copy on"}, {"Closed", "2 connections"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("rows: %q", got)
	}
	// A stopped VM's changes outside the network are rows too.
	rows := applyRows(&helperipc.ApplyResult{Changes: []string{"~ resources.memory_mib 128, was 64"}})
	if !reflect.DeepEqual(rows, [][2]string{{"Changed", "resources.memory_mib 128, was 64"}}) {
		t.Fatalf("resource change rows: %q", rows)
	}
}

func TestPolicyApplyRetryReportsSaveFailure(t *testing.T) {
	scriptedDaemon(t, func(helperipc.Request) helperipc.Response {
		return helperipc.Response{
			Log:   "no changes: the network rules are the same as the ones in force\n",
			Apply: &helperipc.ApplyResult{Live: true, SaveFailed: true, Base: "base-1"},
		}
	})
	var stdout, stderr bytes.Buffer
	file := filepath.Join("..", "..", "images", "debian", "policy.json")
	if code := policyApplyCmd([]string{"debian", file}, &stdout, &stderr); code != 1 {
		t.Fatalf("policy apply returned %d, want 1 when the rules were not saved: %s", code, &stderr)
	}
	if !strings.Contains(stdout.String(), "debian already uses these network rules") {
		t.Errorf("missing live rule status: %s", &stdout)
	}
	if !strings.Contains(stderr.String(), "A restart would restore the previous rules") {
		t.Errorf("missing save failure warning: %s", &stderr)
	}
}

// -dry-run shows the changes and sends nothing that changes them. A change to
// a running VM that the daemon does not show to only remove access needs -y
// when there is no terminal to ask on, and its changes are shown first. The
// apply after a preview is bound to the preview's base.
func TestPolicyApplyPreviewsAndAsks(t *testing.T) {
	file := filepath.Join("..", "..", "images", "debian", "policy.json")
	var changes []string
	live, only := true, false
	applied := 0
	var bases []string
	ops := func() func() int {
		scriptedDaemon(t, func(req helperipc.Request) helperipc.Response {
			if !req.DryRun {
				applied++
				bases = append(bases, req.ApplyBase)
			}
			return helperipc.Response{Apply: &helperipc.ApplyResult{Live: live, Changes: changes, OnlyRemoves: only, Base: "base-1"}}
		})
		return func() int { return applied }
	}
	applyCount := ops()
	run := func(args ...string) (int, string, string) {
		var out, errb bytes.Buffer
		rc := policyApplyCmd(append(args, "debian", file), &out, &errb)
		return rc, out.String(), errb.String()
	}

	changes = []string{"+ egress example.com:443", "- egress old.example:443"}
	rc, out, _ := run("-dry-run")
	if rc != 0 || applied != 0 || !strings.Contains(out, "Nothing was applied") || !strings.Contains(out, "Added") || !strings.Contains(out, "Removed") {
		t.Fatalf("dry run: rc=%d applied=%d\n%s", rc, applied, out)
	}
	rc, out, errb := run()
	if rc != 2 || applied != 0 || !strings.Contains(errb, "may add access to the running VM debian") ||
		!strings.Contains(out, "Changes to the running VM debian") || !strings.Contains(out, "Added") {
		t.Fatalf("no terminal, no -y: rc=%d applied=%d\n%s%s", rc, applied, out, errb)
	}
	// -y skips the question only: the changes are shown, and the apply is
	// bound to the preview.
	if rc, out, errb := run("-y"); rc != 0 || applyCount() != 1 || bases[0] != "base-1" || !strings.Contains(out, "Changes to the running VM debian") {
		t.Fatalf("-y: rc=%d applied=%d bases=%q\n%s%s", rc, applied, bases, out, errb)
	}
	// A removal that the daemon cannot vouch for is asked about too.
	changes = []string{"- egress old.example:443"}
	if rc, _, _ := run(); rc != 2 || applyCount() != 1 {
		t.Fatalf("unverified removal: rc=%d applied=%d", rc, applied)
	}
	// A removal that the daemon establishes narrows access, so nothing is asked.
	only = true
	if rc, out, errb := run(); rc != 0 || applyCount() != 2 || !strings.Contains(out, "Removed") || bases[1] != "base-1" {
		t.Fatalf("removal: rc=%d applied=%d bases=%q\n%s%s", rc, applied, bases, out, errb)
	}
	// A stopped VM's next start uses the new policy, so a change that may
	// add access is asked about too.
	live, only = false, false
	changes = []string{"+ egress example.com:443"}
	if rc, out, errb := run(); rc != 2 || applyCount() != 2 || !strings.Contains(out, "Changes to the stopped VM debian") || !strings.Contains(errb, "may add access to the stopped VM debian") {
		t.Fatalf("stopped VM: rc=%d applied=%d\n%s%s", rc, applied, out, errb)
	}
	if rc, _, errb := run("-y"); rc != 0 || applyCount() != 3 || bases[2] != "base-1" {
		t.Fatalf("stopped VM with -y: rc=%d applied=%d bases=%q\n%s", rc, applied, bases, errb)
	}
}

// With -y too, a change to the VM or its policy between the preview and the
// apply is refused, and the change made meanwhile stays.
func TestPolicyApplyYesKeepsTheBase(t *testing.T) {
	file := filepath.Join("..", "..", "images", "debian", "policy.json")
	current, policyText := "base-1", "edited meanwhile"
	var sent []helperipc.Request
	scriptedDaemon(t, func(req helperipc.Request) helperipc.Response {
		sent = append(sent, req)
		if req.DryRun {
			base := current
			current = "base-2" // another user edits the policy after the preview
			return helperipc.Response{Apply: &helperipc.ApplyResult{Live: true, Changes: []string{"+ egress example.com:443"}, Base: base}}
		}
		if req.ApplyBase != current {
			return helperipc.Response{Error: "the VM or its policy changed after the preview, so nothing was changed"}
		}
		policyText = req.Policy
		return helperipc.Response{Apply: &helperipc.ApplyResult{Live: true}}
	})
	var out, errb bytes.Buffer
	rc := policyApplyCmd([]string{"-y", "debian", file}, &out, &errb)
	if rc != 1 || policyText != "edited meanwhile" || !strings.Contains(errb.String(), "changed after the preview") {
		t.Fatalf("rc=%d policy %q\n%s%s", rc, policyText, &out, &errb)
	}
	if len(sent) != 2 || !sent[0].DryRun || sent[1].DryRun || sent[1].ApplyBase != "base-1" {
		t.Fatalf("requests: %+v", sent)
	}
}

// A file written for another hostname applies to the VM chosen: the daemon
// gets a copy with the VM's hostname, the preview and the apply send the same
// bytes for the same VM, and the file stays as it is. A file that would make
// the VM route to itself is refused before anything is sent. A change refused
// as stale says so, and the old argument errors stay.
func TestPolicyApplyToAnotherVM(t *testing.T) {
	file := filepath.Join(t.TempDir(), "baseline.json")
	src, err := os.ReadFile(filepath.Join("..", "..", "images", "debian", "policy.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, src, 0o600); err != nil {
		t.Fatal(err)
	}
	var sent []helperipc.Request
	stale := false
	scriptedDaemon(t, func(r helperipc.Request) helperipc.Response {
		sent = append(sent, r)
		if stale && !r.DryRun {
			return helperipc.Response{Error: "the VM or its policy changed after the preview, so nothing was changed"}
		}
		return helperipc.Response{Apply: &helperipc.ApplyResult{Live: true, Changes: []string{"+ egress to example.com:443"}, Base: "b1"}}
	})
	var out, errb bytes.Buffer
	if rc := policyApplyCmd([]string{"-y", "@web", file}, &out, &errb); rc != 0 {
		t.Fatalf("rc=%d\n%s%s", rc, &out, &errb)
	}
	if len(sent) != 2 || sent[0].Policy != sent[1].Policy || sent[0].Name != "web" || sent[1].Name != "web" || sent[1].ApplyBase != "b1" {
		t.Fatalf("requests: %+v", sent)
	}
	if p, err := policy.Parse([]byte(sent[1].Policy)); err != nil || p.Name != "web" {
		t.Fatalf("sent policy: %v %v", p, err)
	}
	for _, want := range []string{"Applied the new network rules to web", "debian in the file, web in the copy applied", file} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, &out)
		}
	}
	if now, _ := os.ReadFile(file); !bytes.Equal(now, src) {
		t.Error("the file changed")
	}

	// A refusal of the apply after the preview fails and names the VM.
	stale, sent = true, nil
	out.Reset()
	errb.Reset()
	if rc := policyApplyCmd([]string{"-y", "@web", file}, &out, &errb); rc != 1 || !strings.Contains(errb.String(), "changed after the preview") {
		t.Fatalf("stale apply: rc=%d\n%s", rc, &errb)
	}

	// Routing to db and applying to db would make db connect to itself.
	routed := strings.Replace(string(src), `"network": {`, `"network": {"routes": [{"to": "db", "port": 5432}],`, 1)
	if routed == string(src) {
		t.Fatal("the example policy has no network section to add a route to")
	}
	if err := os.WriteFile(file, []byte(routed), 0o600); err != nil {
		t.Fatal(err)
	}
	sent = nil
	errb.Reset()
	if rc := policyApplyCmd([]string{"@db", file}, &out, &errb); rc != 1 || len(sent) != 0 || !strings.Contains(errb.String(), "make db connect to itself") {
		t.Fatalf("self route: rc=%d sent=%d\n%s", rc, len(sent), &errb)
	}
	for _, args := range [][]string{{file}, {"-name", "debian"}, {"debian", file, "extra"}} {
		errb.Reset()
		if rc := policyApplyCmd(args, &out, &errb); rc != 2 || len(sent) != 0 {
			t.Errorf("%q: rc=%d sent=%d", args, rc, len(sent))
		}
	}
}
