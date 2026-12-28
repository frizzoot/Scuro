package cli

import (
	"bytes"
	"strings"
	"testing"

	"scuro/internal/helperipc"
)

func TestPolicyApplyAllowRead(t *testing.T) {
	home(t)
	var sent []helperipc.Request
	reply := helperipc.Response{Apply: &helperipc.ApplyResult{Live: true, Changes: []string{"+ egress to files.example.org:443 (read-only)"}, Base: "running"}}
	scriptedDaemonLists(t, func(req helperipc.Request) helperipc.Response {
		if req.Op == helperipc.OpAllowRead {
			sent = append(sent, req)
			return reply
		}
		return helperipc.Response{Error: "unexpected " + req.Op}
	}, true)
	try := func(args ...string) (int, string, string) {
		sent = nil
		var out, errOut bytes.Buffer
		rc := run(append([]string{"policy", "apply"}, args...), &out, &errOut)
		return rc, out.String(), errOut.String()
	}
	rc, out, errOut := try("-y", "-instance", "BOOT", "-allow-read", "files.example.org:443", "@web")
	if rc != 0 || len(sent) != 2 || !sent[0].DryRun || sent[1].DryRun || sent[1].ApplyBase != "running" || sent[1].AllowRead != "files.example.org:443" || sent[1].ExpectedInstance != "BOOT" || sent[1].Policy != "" {
		t.Fatalf("%d %+v\n%s%s", rc, sent, out, errOut)
	}
	if !strings.Contains(out, "Already allowed") {
		t.Errorf("the next start is not explained:\n%s", out)
	}
	// Without a terminal and -y nothing changes.
	if rc, _, _ := try("-allow-read", "files.example.org:443", "@web"); rc == 0 || len(sent) != 1 {
		t.Errorf("status %d, %d requests", rc, len(sent))
	}
	// A review of one site is not a review of another.
	_, out, _ = try("-dry-run", "-json", "-allow-read", "files.example.org:443", "@web")
	_, after, _ := strings.Cut(out, `"base": "`)
	base, _, _ := strings.Cut(after, `"`)
	if rc, _, _ := try("-y", "-base", base, "-allow-read", "other.example.org:443", "@web"); rc != 1 || len(sent) != 1 {
		t.Errorf("another site: status %d, %d requests", rc, len(sent))
	}
	if rc, _, _ := try("-y", "-base", base, "-allow-read", "files.example.org:443", "@web"); rc != 0 || len(sent) != 2 {
		t.Errorf("the reviewed site: status %d, %d requests", rc, len(sent))
	}
	for _, args := range [][]string{
		{"-allow-read", "", "@web"}, {"-allow-read", "x.example.org:443"}, {"-allow-read", "x.example.org:443", "@web", "web.json"},
		{"-instance", "BOOT", "@web", "web.json"}, {"-allow-read", "x.example.org:443", "-instance", "", "@web"},
	} {
		if rc, _, _ := try(args...); rc != 2 || len(sent) != 0 {
			t.Errorf("%q: status %d, %d requests", args, rc, len(sent))
		}
	}
	// A change without a next start is said once: in the review, or in the
	// result when nothing had to be reviewed.
	reply.Apply.LiveOnly = true
	for _, removes := range []bool{false, true} {
		reply.Apply.OnlyRemoves = removes
		_, out, errOut := try("-y", "-allow-read", "files.example.org:443", "@web")
		if n := strings.Count(out+errOut, "cannot be saved for the next start"); n != 1 {
			t.Errorf("only removes %t: said %d times\n%s%s", removes, n, out, errOut)
		}
	}
	reply = helperipc.Response{Error: `daemon: unknown op "allow-read"`}
	if rc, _, errOut := try("-y", "-allow-read", "files.example.org:443", "@web"); rc != 1 || !strings.Contains(errOut, "older than this command") {
		t.Errorf("status %d: %s", rc, errOut)
	}
}

// The running VM has the rule, and only its next start gets it. That is new
// access, also from a service that does not say that the saved policy differs.
func TestPolicyApplyAllowReadForTheNextStart(t *testing.T) {
	home(t)
	for _, differs := range []bool{true, false} {
		sent := 0
		scriptedDaemonLists(t, func(req helperipc.Request) helperipc.Response {
			sent++
			a := &helperipc.ApplyResult{Live: true, SavedChanges: []string{"+ egress to files.example.org:443 (read-only)"}, Base: "running"}
			a.SavedDiffers = differs && req.DryRun
			return helperipc.Response{Apply: a}
		}, true)
		try := func(args ...string) (int, string, string) {
			sent = 0
			var out, errOut bytes.Buffer
			rc := run(append([]string{"policy", "apply", "-allow-read", "files.example.org:443"}, append(args, "@web")...), &out, &errOut)
			return rc, out.String(), errOut.String()
		}
		if rc, out, errOut := try(); rc == 0 || sent != 1 || !strings.Contains(errOut, "may add access at the next start") {
			t.Errorf("without -y: status %d, %d requests\n%s%s", rc, sent, out, errOut)
		}
		if rc, out, _ := try("-dry-run"); rc != 0 || sent != 1 || strings.Contains(out, "Nothing was changed") || !strings.Contains(out, "At the next start:") || !strings.Contains(out, "files.example.org:443 (read-only)") {
			t.Errorf("dry run: status %d, %d requests\n%s", rc, sent, out)
		}
		if rc, out, _ := try("-y"); rc != 0 || sent != 2 || !strings.Contains(out, "OK: Saved the rule for the next start of web") {
			t.Errorf("with -y: status %d, %d requests\n%s", rc, sent, out)
		}
		if rc, out, _ := try("-y", "-json"); rc != 0 || !strings.Contains(out, `"saved_changes": [`) || !strings.Contains(out, "+ egress") {
			t.Errorf("json: status %d\n%s", rc, out)
		}
	}
}
