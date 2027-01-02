package dashboard

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"scuro/internal/app"
	"scuro/internal/helperipc"
	"scuro/internal/policy"
)

const polBase = `{"version":1,"name":"web","image":{"min_tier":"native"},
 "resources":{"vcpus":1,"memory_mib":256},"gpu":{"mode":"none"},
 "network":{"egress":[{"host":"api.example.com","ports":[443],"access":"full"}]}}`

func mustPolicy(t *testing.T, text string) *policy.Policy {
	t.Helper()
	p, err := policy.Parse([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestScanPoliciesChecksEachFile(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "web.json"), []byte(polBase), 0o644)
	os.WriteFile(filepath.Join(dir, "broken.json"), []byte(`{"version":1,"nmae":"x"}`), 0o644)
	os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("x"), 0o644)
	os.Mkdir(filepath.Join(dir, "sub.json"), 0o755)
	// A link is read as `scuro create -from` reads it: only when it leads to a
	// regular file.
	elsewhere := t.TempDir()
	os.WriteFile(filepath.Join(elsewhere, "kept.json"), []byte(strings.Replace(polBase, `"name":"web"`, `"name":"linked"`, 1)), 0o644)
	os.Symlink(filepath.Join(elsewhere, "kept.json"), filepath.Join(dir, "linked.json"))
	os.Symlink(elsewhere, filepath.Join(dir, "folder.json"))
	os.Symlink(filepath.Join(elsewhere, "gone.json"), filepath.Join(dir, "gone.json"))
	files, issues := app.ScanPolicyDirs([]string{dir, dir, filepath.Join(dir, "missing")})
	if len(files) != 3 || len(issues) != 0 {
		t.Fatalf("files: %+v\nissues: %q", files, issues)
	}
	var web, bad, linked app.PolFile
	for _, f := range files {
		switch f.File {
		case "web.json":
			web = f
		case "linked.json":
			linked = f
		default:
			bad = f
		}
	}
	if web.Pol == nil || web.Pol.Name != "web" || !web.Writable {
		t.Errorf("web: %+v", web)
	}
	// A file that was read but is not valid is listed, and is no scan issue.
	if bad.Pol != nil || len(bad.Problems) == 0 || bad.Unread != "" || bad.Label() != "broken" {
		t.Errorf("broken: %+v", bad)
	}
	if linked.Pol == nil || linked.Pol.Name != "linked" {
		t.Errorf("linked: %+v", linked)
	}
}

// A file that cannot be read is listed with its reason, and the scan says it
// did not read everything.
func TestScanPoliciesReportsAFileItCannotRead(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads every file")
	}
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "db.json"), []byte(polBase), 0o000)
	files, issues := app.ScanPolicyDirs([]string{dir})
	if len(files) != 1 || files[0].Unread == "" || files[0].Pol != nil {
		t.Fatalf("files: %+v", files)
	}
	if len(issues) != 1 || !strings.Contains(issues[0], "Cannot read the policy file") || !strings.Contains(issues[0], "db.json: permission denied") {
		t.Errorf("issues: %q", issues)
	}
}

func TestPolicyDiffInPlainWords(t *testing.T) {
	old := mustPolicy(t, polBase)
	more := strings.Replace(polBase, `"ports":[443],"access":"full"}]`, `"ports":[443],"access":"full"},{"host":"cdn.example.com","ports":[443],"access":"full"}]`, 1)
	more = strings.Replace(more, `"network":`, `"boot":{"tpm":"off_insecure"},"network":`, 1)
	d := diffPolicies(old, mustPolicy(t, more))
	var texts []string
	loose := false
	for _, x := range d {
		texts = append(texts, x.Sign+" "+x.Text)
		loose = loose || x.Loose
	}
	got := strings.Join(texts, "\n")
	if !strings.Contains(got, "+ Internet: Full access, port 443: cdn.example.com") || !loose || !strings.Contains(got, "+ Turned Off: TPM") {
		t.Errorf("diff:\n%s", got)
	}
	if strings.Contains(got, "api.example.com") {
		t.Errorf("an unchanged rule was listed:\n%s", got)
	}
	if len(diffPolicies(old, old)) != 0 {
		t.Error("the same policy must have no differences")
	}
	back := diffPolicies(mustPolicy(t, more), old)
	if len(back) == 0 || back[0].Sign != "-" {
		t.Errorf("removals: %+v", back)
	}
}

func polModel(t *testing.T, fileText, liveText string, running bool) *dashModel {
	m := testModel()
	m.color, m.w, m.h = true, 120, 30
	dir := t.TempDir()
	path := filepath.Join(dir, "web.json")
	os.WriteFile(path, []byte(fileText), 0o644)
	var live []helperipc.VMPolicy
	if liveText != "" {
		p := mustPolicy(t, liveText)
		b, _ := json.Marshal(p)
		live = append(live, helperipc.VMPolicy{Name: "web", Running: running, Text: string(b)})
	}
	m.setPolicies(scanPolicies(dir), live)
	m.mode = modePolicies
	return m
}

func plainRender(m *dashModel) string {
	return regexp.MustCompile("\x1b\\[[0-9;]*m").ReplaceAllString(m.render(), "")
}

// The list shows files: name, check, the hostname written in each and its
// directory. It says nothing about which VMs use a file.
func TestPolicyListStates(t *testing.T) {
	cases := []struct{ file, want string }{
		{polBase, "Valid"},
		{`{"version":1}`, "Invalid ("},
	}
	for _, c := range cases {
		m := polModel(t, c.file, polBase, true)
		out := plainRender(m)
		for _, want := range []string{"POLICY FILE", "CHECK", "HOSTNAME IN FILE", "web.json", c.want, "Editing this file changes no VM"} {
			if !strings.Contains(out, want) {
				t.Errorf("want %q:\n%s", want, out)
			}
		}
		for _, gone := range []string{"Applied", "Differs", "Not in use"} {
			if strings.Contains(out, gone) {
				t.Errorf("the list compares a file with a VM (%q):\n%s", gone, out)
			}
		}
	}
	// Two files of the same name are told apart by their directories.
	m := polModel(t, polBase, polBase, true)
	other := t.TempDir()
	os.WriteFile(filepath.Join(other, "web.json"), []byte(polBase), 0o644)
	m.setPolicies(append(m.polFiles, scanPolicies(other)...), m.polLive)
	if out := plainRender(m); strings.Count(out, "web.json (") != 2 {
		t.Errorf("same file names are not told apart:\n%s", out)
	}
	// When the VMs' policies cannot be read, the files stay listed.
	m = polModel(t, polBase, "", true)
	m.result(dashResult{act: app.DashAction{Req: helperipc.Request{Op: opPolicyScan}, Local: true}, resp: &helperipc.Response{}, pol: m.polFiles, liveErr: "daemon not running"})
	if out := plainRender(m); !strings.Contains(out, "web.json") || !strings.Contains(out, "cannot be read: daemon not running") {
		t.Errorf("files hidden by a VM read error:\n%s", out)
	}
	if a := press(m, "a"); a != nil || m.mode == modeMenu || !strings.Contains(m.status, "Cannot choose a VM") {
		t.Errorf("a without the VM list: %+v %v %q", a, m.mode, m.status)
	}
}

// polVM is a VM of polModel, as the VM list shows it.
func polVM(m *dashModel, name, def, inst string, running bool) {
	st := helperipc.StateStopped
	if running {
		st = helperipc.StateRunning
	}
	vms := slices.DeleteFunc(slices.Clone(m.allVMs), func(v helperipc.VMInfo) bool { return v.Name == name })
	m.setVMs(append(vms, helperipc.VMInfo{Name: name, Definition: def, Instance: inst, State: st}))
}

// previewed answers the preview a with res, or with the error why.
func previewed(m *dashModel, a *app.DashAction, res helperipc.ApplyResult, why string) {
	m.result(dashResult{act: *a, resp: &helperipc.Response{Apply: &res, Error: why}})
}

// The page shows the file; a chooses a VM, the daemon previews the change,
// and the review shows it with Back first. Only the reviewed bytes are sent,
// bound to the preview.
func TestPolicyPageAndApply(t *testing.T) {
	more := strings.Replace(polBase, `[443],"access":"full"}]`, `[443],"access":"full"},{"host":"b.example.com","ports":[80],"access":"full"}]`, 1)
	m := polModel(t, more, polBase, true)
	polVM(m, "web", "d1", "i1", true)
	m.polLive[0].Base = "b0"
	press(m, "\r")
	if m.mode != modePolicy {
		t.Fatalf("Enter: %v", m.mode)
	}
	out := plainRender(m)
	for _, want := range []string{"POLICY FILE web.json", "web in the file", "Full access, port 80: b.example.com", "Editing this file changes no VM"} {
		if !strings.Contains(out, want) {
			t.Errorf("page lacks %q:\n%s", want, out)
		}
	}
	press(m, "a")
	if m.mode != modeMenu || !strings.Contains(m.menu.title, "Apply web.json to which VM") || m.menu.items[0].label != "web" {
		t.Fatalf("picker: %v %q %+v", m.mode, m.menu.title, m.menu.items)
	}
	pre := press(m, "\r")
	if pre == nil || pre.Req.Op != helperipc.OpApply || !pre.Req.DryRun || pre.Req.Name != "web" || pre.Req.ApplyBase != "b0" || pre.Req.Policy != more {
		t.Fatalf("preview %+v", pre)
	}
	before := len(m.msgs)
	previewed(m, pre, helperipc.ApplyResult{Live: true, Changes: []string{"+ egress to b.example.com:80"}, Base: "b1"}, "")
	if len(m.msgs) != before {
		t.Error("a preview made an Activity record")
	}
	out = plainRender(m)
	for _, want := range []string{"Review Policy Change", "File", "web.json", "VM: web · Running", "Now, and at the next start", "+ egress to b.example.com:80", "Back", "Apply Now"} {
		if !strings.Contains(out, want) {
			t.Errorf("review lacks %q:\n%s", want, out)
		}
	}
	// Enter on Back (the default) changes nothing and returns to the choice.
	if a := press(m, "\r"); a != nil || m.mode != modeMenu || !strings.Contains(m.menu.title, "to which VM") {
		t.Fatalf("Back: %+v %v %q", a, m.mode, m.menu.title)
	}
	pre = press(m, "\r")
	previewed(m, pre, helperipc.ApplyResult{Live: true, Changes: []string{"+ egress to b.example.com:80"}, Base: "b1"}, "")
	plainRender(m)
	a := press(m, "\x1b[B\r")
	if a == nil || a.Req.Op != helperipc.OpApply || a.Req.DryRun || a.Req.Policy != more || a.Req.Name != "web" || a.Req.ApplyBase != "b1" || m.mode != modePolicy {
		t.Fatalf("apply %+v mode %v", a, m.mode)
	}
	next := m.result(dashResult{act: *a, resp: &helperipc.Response{Apply: &helperipc.ApplyResult{Live: true, Changes: []string{"+ egress to b.example.com:80"}}}})
	if m.statusE || m.status != "Applied web.json to web: 1 change" {
		t.Fatalf("status %q", m.status)
	}
	if r := m.msgs[len(m.msgs)-1]; r.result != resCompleted || r.vm != "web" || r.def != "d1" {
		t.Errorf("record %+v", r)
	}
	if next == nil || next.Req.Op != opPolicyScan {
		t.Errorf("the policies are not read again: %+v", next)
	}
}

// A running VM that cannot take the change shows the setting that needs a
// stop and offers Machines; a stopped VM saves any change for its next start.
func TestApplyThatNeedsAStopShowsTheBlocker(t *testing.T) {
	bigger := strings.Replace(polBase, `"memory_mib":256`, `"memory_mib":512`, 1)
	m := polModel(t, bigger, polBase, true)
	polVM(m, "web", "d1", "i1", true)
	press(m, "\r")
	pre := press(m, "a\r")
	previewed(m, pre, helperipc.ApplyResult{RequiresStop: true}, "resources changed (memory 512 MiB, was 256 MiB). Stop and start web with the updated policy saved while it is stopped")
	out := strings.Join(strings.Fields(plainRender(m)), " ")
	for _, want := range []string{"Stop required: Resources changed", "A stop and start alone does not apply the file", "Open in Machines"} {
		if !strings.Contains(out, want) {
			t.Errorf("blocker lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "Apply Now") {
		t.Errorf("a blocked change is offered:\n%s", out)
	}
	press(m, "\x1b[B\r")
	if v, ok := m.selected(); m.mode != modeList || !ok || v.Name != "web" {
		t.Fatalf("Open in Machines: %v %+v", m.mode, v)
	}
	m = polModel(t, bigger, polBase, false)
	polVM(m, "web", "d1", "", false)
	press(m, "\r")
	pre = press(m, "a\r")
	previewed(m, pre, helperipc.ApplyResult{Changes: []string{"~ resources.memory_mib 512, was 256"}, Base: "s1"}, "")
	out = plainRender(m)
	for _, want := range []string{"At the next start. The VM stays stopped", "Replaces the complete saved policy", "Save for Next Start"} {
		if !strings.Contains(out, want) {
			t.Errorf("stopped review lacks %q:\n%s", want, out)
		}
	}
}

func TestLoosenedProtectionIsFlagged(t *testing.T) {
	loose := strings.Replace(polBase, `"network":`, `"boot":{"tpm":"off_insecure"},"network":`, 1)
	m := polModel(t, loose, polBase, false)
	polVM(m, "web", "d1", "", false)
	press(m, "\r")
	pre := press(m, "a\r")
	previewed(m, pre, helperipc.ApplyResult{Changes: []string{"~ boot.tpm off_insecure"}, Base: "s1"}, "")
	if out := plainRender(m); !strings.Contains(out, "Disables protection") {
		t.Fatalf("review:\n%s", out)
	}
	// Structured roles: change lines stay neutral (never green), consequences are warned.
	for i, text := range m.menu.info {
		if strings.HasPrefix(text, "  ~ ") && m.menu.infoRoles[i] != infoPlain {
			t.Errorf("change line %q got role %v, want infoPlain", text, m.menu.infoRoles[i])
		}
		if strings.HasPrefix(text, "Disables protection:") && m.menu.infoRoles[i] != infoWarn {
			t.Errorf("consequence %q got role %v, want infoWarn", text, m.menu.infoRoles[i])
		}
	}
}

func TestMakeCopyAndEditAndPostEditReview(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	m := polModel(t, polBase, polBase, true)
	polVM(m, "web", "d1", "i1", true)
	m.polFiles[0].Writable = false
	m.polFiles[0].Dir = "/usr/share/scuro/policies"
	press(m, "e")
	if m.mode != modeMenu || m.menu.title != "Read-Only Policy File" {
		t.Fatalf("expected Read-Only Policy File menu, got %v %q", m.mode, m.menu.title)
	}
	plainRender(m) // mark info lines seen before confirming
	// Choose "Make Copy and Edit" (index 3).
	writeAct := press(m, "\x1b[B\x1b[B\x1b[B\r")
	if writeAct == nil || writeAct.Req.Op != opPolicyWrite || len(writeAct.Argv) != 3 || !m.polEditAfterWrite {
		t.Fatalf("Make Copy and Edit action: %+v editAfter=%v", writeAct, m.polEditAfterWrite)
	}
	// A failed copy must never open the editor and must clear polEditAfterWrite.
	if next := m.result(dashResult{act: *writeAct, err: errors.New("disk full")}); next != nil || m.polEditAfterWrite {
		t.Fatalf("failed copy opened editor: %+v editAfter=%v", next, m.polEditAfterWrite)
	}
	// Exercise the actual runPolicyWrite writer on Make Copy and Edit.
	m.polEditAfterWrite = true
	writtenPath, err := runPolicyWrite(writeAct.Argv)
	if err != nil {
		t.Fatalf("runPolicyWrite(%v) failed: %v", writeAct.Argv, err)
	}
	editAct := m.result(dashResult{act: *writeAct, resp: &helperipc.Response{Log: writtenPath}})
	if editAct == nil || editAct.Req.Op != opPolicyEdit || editAct.Argv[0] != writtenPath {
		t.Fatalf("successful copy did not chain to editor: %+v", editAct)
	}
	// Unchanged editor exit must not prompt for apply.
	scanUnchanged := m.result(dashResult{act: *editAct, resp: &helperipc.Response{Log: "unchanged"}})
	if m.polEditedPath != "" || scanUnchanged == nil || scanUnchanged.Req.Op != opPolicyScan {
		t.Fatalf("unchanged edit set polEditedPath=%q next=%+v", m.polEditedPath, scanUnchanged)
	}
	// Changed valid edit with unambiguous matching VM offers Review for this VM.
	editAct.Argv = []string{m.polFiles[0].Path}
	scanChanged := m.result(dashResult{act: *editAct, resp: &helperipc.Response{Log: "changed"}})
	if m.polEditedPath != m.polFiles[0].Path {
		t.Fatalf("changed edit did not record polEditedPath: %q", m.polEditedPath)
	}
	m.result(dashResult{act: *scanChanged, pol: m.polFiles, live: m.polLive})
	if m.mode != modeMenu || m.menu.title != "Policy File Changed" || len(m.menu.items) != 2 || m.menu.items[1].label != "Review for this VM" {
		t.Fatalf("expected Policy File Changed review prompt, got %v %q %+v", m.mode, m.menu.title, m.menu.items)
	}
}

func TestPolicyNothingToApply(t *testing.T) {
	m := polModel(t, polBase, polBase, true)
	polVM(m, "web", "d1", "i1", true)
	press(m, "\r")
	pre := press(m, "a\r")
	previewed(m, pre, helperipc.ApplyResult{Live: true, Base: "b1"}, "")
	if out := plainRender(m); !strings.Contains(out, "Already matches this VM") || len(m.menu.items) != 1 {
		t.Fatalf("no change offers an apply:\n%s", out)
	}
	// No VM to choose: Back, or a new VM from the file.
	m = polModel(t, polBase, "", true)
	press(m, "\r")
	if press(m, "a"); m.mode != modeMenu || !strings.Contains(m.menu.title, "No VM that this account can manage") || m.menu.items[1].label != "New VM" {
		t.Fatalf("no VM: %v %q", m.mode, m.menu.title)
	}
	m = polModel(t, `{"version":1}`, "", true)
	press(m, "\r")
	if out := plainRender(m); !strings.Contains(out, "until these problems are fixed") {
		t.Errorf("problems not shown:\n%s", out)
	}
	if a := press(m, "a"); a != nil || !strings.Contains(m.status, "Fix the problems") {
		t.Fatalf("%+v %q", a, m.status)
	}
}

func TestPolicyEditAndReadOnly(t *testing.T) {
	m := polModel(t, polBase, polBase, true)
	press(m, "\r")
	a := press(m, "e")
	if a == nil || a.Req.Op != opPolicyEdit || !a.Local || !strings.HasSuffix(a.Argv[0], "web.json") {
		t.Fatalf("edit action %+v", a)
	}
	if next := m.result(dashResult{act: *a, resp: &helperipc.Response{}}); next == nil || next.Req.Op != opPolicyScan {
		t.Fatalf("after editing the files are read again: %+v", next)
	}
	m.readOnly = true
	for _, k := range []string{"e", "a", "\r"} {
		if a := press(m, k); a != nil || m.mode == modeConfirm {
			t.Fatalf("read-only %q: %+v", k, a)
		}
	}
	if readOnlyOps[opPolicyEdit] || readOnlyOps[helperipc.OpApply] {
		t.Error("editing and applying must not be allowed in read-only mode")
	}
	if !readOnlyOps[opPolicyScan] {
		t.Error("reading policies must work in read-only mode")
	}
	if out := m.keyHint(120); strings.Contains(out, "Edit") || strings.Contains(out, "Apply") {
		t.Errorf("read-only key line offers changes: %q", out)
	}
	// An unwritable file cannot be edited: e offers a personal copy, with
	// Back first, and never writes over the original.
	m = polModel(t, polBase, polBase, true)
	m.polFiles[0].Writable = false
	press(m, "\r")
	if a := press(m, "e"); a != nil || m.mode != modeMenu || m.menu.items[0].label != "Back" {
		t.Fatalf("unwritable: %+v mode %v", a, m.mode)
	}
	if info := strings.Join(m.menu.info, " "); !strings.Contains(info, "Read-Only") || !strings.Contains(info, "Personal copy: ") {
		t.Fatalf("read-only menu: %q", info)
	}
	plainRender(m)
	a = press(m, "\x1b[B\x1b[B\r")
	if a == nil || a.Req.Op != opPolicyWrite || a.Argv[2] != personalPolicyDir() || a.Argv[1] != string(m.polFiles[0].Text) {
		t.Fatalf("personal copy: %+v", a)
	}
}

func TestPolicyScreensRender(t *testing.T) {
	more := strings.Replace(polBase, `"name":"web"`, `"name":"web"`, 1)
	m := polModel(t, more, polBase, true)
	m.polFiles[0].Pol.Name = "ev\x1b[2Jil"
	for _, mode := range []dashMode{modePolicies, modePolicy} {
		m.mode = mode
		for _, size := range [][2]int{{140, 30}, {80, 12}, {40, 8}, {10, 3}} {
			m.w, m.h = size[0], size[1]
			out := plainRender(m)
			if strings.Count(out, "\n")+1 != max(m.h, 6) {
				t.Errorf("mode %v size %v: %d lines", mode, size, strings.Count(out, "\n")+1)
			}
			if strings.ContainsAny(strings.ReplaceAll(out, "\n", ""), "\x07\x1b") {
				t.Errorf("control character on screen: %q", out)
			}
			for _, l := range strings.Split(out, "\n") {
				if utf8.RuneCountInString(l) > max(m.w, 20) {
					t.Errorf("line too wide: %q", l)
				}
			}
		}
	}
}

func TestApplyOutcome(t *testing.T) {
	say := func(saving bool, r *helperipc.Response) string {
		got, _ := applyOutcome("web", "base.json", saving, r)
		return got
	}
	for want, r := range map[string]*helperipc.Response{
		"Applied base.json to web: 2 changes, 1 connection closed": {Apply: &helperipc.ApplyResult{Live: true, Changes: []string{"+ a", "~ b"}, Closed: 1}},
		"Applied base.json to web: 1 change":                       {Apply: &helperipc.ApplyResult{Live: true, Changes: []string{"~ bandwidth no cap"}}},
		"Saved base.json for the next start of web: 1 change":      {Apply: &helperipc.ApplyResult{Changes: []string{"~ saved policy"}}},
		"No changes for web":                                       {Apply: &helperipc.ApplyResult{Live: true}},
	} {
		if got := say(false, r); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
	if got := say(true, &helperipc.Response{Apply: &helperipc.ApplyResult{Live: true}}); got != "Saved the active rules for the next start of web" {
		t.Errorf("save of live rules: %q", got)
	}
	if got, warn := applyOutcome("web", "base.json", false, &helperipc.Response{Apply: &helperipc.ApplyResult{Live: true, Changes: []string{"+ a"}, SaveFailed: true}}); !warn ||
		!strings.HasPrefix(got, "Partial: ") || !strings.Contains(got, "A restart would restore the previous rules") {
		t.Errorf("save failure: %q %v", got, warn)
	}
}

// The preview and the daemon must agree on what an edit changes: an edit of
// access mode, bandwidth, byte budget or inspection rate is a change in both.
func TestPreviewSeesEveryLiveSetting(t *testing.T) {
	old := mustPolicy(t, polBase)
	edits := map[string]string{
		"access mode":     strings.Replace(polBase, `"ports":[443],"access":"full"}`, `"ports":[443],"access":"read_only"}`, 1),
		"bandwidth":       strings.Replace(polBase, `"egress"`, `"bandwidth":{"up_mbit":5},"egress"`, 1),
		"byte budget":     strings.Replace(polBase, `"egress"`, `"byte_budget":{"upload_mib":10},"egress"`, 1),
		"inspection rate": strings.Replace(polBase, `"egress"`, `"inspect_requests_per_minute":30,"egress"`, 1),
		"connect rate":    strings.Replace(polBase, `"egress"`, `"connect_rate":{"per_second":5,"burst":10},"egress"`, 1),
	}
	for name, text := range edits {
		d := diffPolicies(old, mustPolicy(t, text))
		if len(d) == 0 {
			t.Errorf("%s: the preview says nothing changes", name)
		}
	}
}

// A narrow terminal keeps the access level, ports and the whole name of a
// long destination, the image pins and the receiver of a real secret value.
func TestPolicyRowsKeepAccessAtNarrowWidths(t *testing.T) {
	long := "registry.integration.artifacts.production.us-east.example.org"
	p := mustPolicy(t, `{"version":1,"name":"web","image":{"min_tier":"native","digests":["sha256:`+strings.Repeat("ab", 32)+`"]},
	 "resources":{"vcpus":1,"memory_mib":256},"gpu":{"mode":"none"},
	 "network":{"egress":[{"host":"*","ports":[80,443],"access":"read_only"},{"host":"`+long+`","ports":[443],"access":"full"}],
	 "secrets":[{"name":"llm-token","env":"LLAMA_API_KEY","verify":true}]}}`)
	for _, w := range []int{60, 80, 120} {
		m := &dashModel{w: w}
		var lines []string
		m.policyRows(p, w, &lines)
		text := strings.Join(lines, "\n")
		for _, want := range []string{"Full access, port 443:", "Images      sha256:abababababababab", "llm-token: real value in LLAMA_API_KEY"} {
			if !strings.Contains(text, want) {
				t.Errorf("width %d lacks %q:\n%s", w, want, text)
			}
		}
		if !strings.Contains(strings.Join(strings.Fields(text), ""), long) {
			t.Errorf("width %d cuts %s:\n%s", w, long, text)
		}
		for _, l := range lines {
			if n := utf8.RuneCountInString(l); n > w {
				t.Errorf("width %d: line of %d: %q", w, n, l)
			}
		}
	}
}

// A policy file that does not pass the checks can only be edited.
func TestInvalidPolicyKeyLine(t *testing.T) {
	m := polModel(t, `{"version":1,"name":"web","bogus":1}`, "", false)
	press(m, "\r")
	h := m.keyHint(120)
	if !strings.Contains(h, "e Edit") || strings.Contains(h, "a Apply") || strings.Contains(h, "r Run") {
		t.Errorf("key line of an invalid policy: %q", h)
	}
}
