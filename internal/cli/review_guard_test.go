package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"scuro/internal/helperipc"
	"scuro/internal/policy"
)

func debianPolicy(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "images", "debian", "policy.json"))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// An apply with -base goes ahead only when the VM state and the policy file
// are the ones that the preview showed. It never replaces the question.
func TestPolicyApplyBoundToAReview(t *testing.T) {
	file := filepath.Join(t.TempDir(), "p.json")
	src := debianPolicy(t)
	write := func(b []byte) {
		if err := os.WriteFile(file, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(src)
	state, only, applied := "state-1", false, []helperipc.Request{}
	scriptedDaemon(t, func(r helperipc.Request) helperipc.Response {
		if !r.DryRun {
			applied = append(applied, r)
		}
		return helperipc.Response{Apply: &helperipc.ApplyResult{Live: true, Changes: []string{"+ egress to example.com:443"}, OnlyRemoves: only, SavedOnlyRemoves: true, Base: state}}
	})
	run := func(args ...string) (int, string, string) {
		var out, errb bytes.Buffer
		rc := policyApplyCmd(append(args, "@web", file), &out, &errb)
		return rc, out.String(), errb.String()
	}
	type preview struct {
		Base             string `json:"base"`
		OnlyRemoves      *bool  `json:"only_removes"`
		SavedOnlyRemoves *bool  `json:"saved_only_removes"`
		DryRun           bool   `json:"dry_run"`
	}
	review := func() preview {
		t.Helper()
		rc, out, errb := run("-dry-run", "-json")
		var p preview
		if err := json.Unmarshal([]byte(out), &p); rc != 0 || err != nil {
			t.Fatalf("rc=%d err=%v\n%s", rc, err, errb)
		}
		return p
	}
	p := review()
	if !p.DryRun || !validReviewBase(p.Base) || p.OnlyRemoves == nil || *p.OnlyRemoves || p.SavedOnlyRemoves == nil || !*p.SavedOnlyRemoves {
		t.Fatalf("preview %+v", p)
	}
	if strings.Contains(p.Base, state) || review().Base != p.Base {
		t.Error("the base of the same review changed")
	}

	// Values that are no review: refused before anything is asked or sent.
	for _, bad := range []string{"", "state-1", p.Base[:63], strings.ToUpper(p.Base), p.Base + "0"} {
		if rc, _, _ := run("-y", "-base", bad); rc != 2 || len(applied) != 0 {
			t.Errorf("base %q: rc=%d applied=%d", bad, rc, len(applied))
		}
	}
	if rc, _, _ := run("-dry-run", "-base", p.Base); rc != 2 {
		t.Errorf("-dry-run with -base: rc=%d", rc)
	}

	// The question stays: -base alone does not approve added access.
	if rc, _, errb := run("-base", p.Base); rc != 2 || len(applied) != 0 || !strings.Contains(errb, "may add access") {
		t.Errorf("-base without -y: rc=%d applied=%d\n%s", rc, len(applied), errb)
	}

	stale := func(what string) {
		t.Helper()
		if rc, _, errb := run("-y", "-json", "-base", p.Base); rc != 1 || len(applied) != 0 || !strings.Contains(errb, "changed after the review") {
			t.Errorf("%s: rc=%d applied=%d\n%s", what, rc, len(applied), errb)
		}
	}
	state = "state-2"
	stale("another VM state")
	only = true
	stale("another VM state, a change that only removes")
	state, only = "state-1", false
	edited := bytes.Replace(src, []byte("deb.debian.org"), []byte("other.example"), 1)
	if bytes.Equal(edited, src) {
		t.Fatal("the test file did not change")
	}
	write(edited)
	stale("another file")
	write(src)

	rc, out, errb := run("-y", "-json", "-base", p.Base)
	if rc != 0 || len(applied) != 1 || applied[0].ApplyBase != "state-1" || applied[0].Name != "web" {
		t.Fatalf("the reviewed change: rc=%d applied=%+v\n%s", rc, applied, errb)
	}
	if strings.Contains(out, `"base"`) || strings.Contains(out, "only_removes") {
		t.Errorf("the result of an apply has review fields:\n%s", out)
	}
}

// policy show @HOSTNAME reads the VM's policy. The JSON holds the whole
// document, so a policy written from it is the same policy.
func TestPolicyShowOfAVM(t *testing.T) {
	text, err := policy.Rename(debianPolicy(t), "web")
	if err != nil {
		t.Fatal(err)
	}
	want, err := policy.Parse(text)
	if err != nil {
		t.Fatal(err)
	}
	var asked []helperipc.Request
	scriptedDaemon(t, func(r helperipc.Request) helperipc.Response {
		asked = append(asked, r)
		if r.Op != helperipc.OpPolicies || r.Name != "web" {
			return helperipc.Response{}
		}
		return helperipc.Response{Policies: []helperipc.VMPolicy{{Name: "web", Running: true, Text: string(text), SavedDiffers: true}}}
	})
	var out, errb bytes.Buffer
	if rc := policyCmd([]string{"show", "-json", "@web"}, &out, &errb); rc != 0 {
		t.Fatalf("rc=%d %s", rc, &errb)
	}
	var got struct {
		Policy       json.RawMessage `json:"policy"`
		Hash         string          `json:"hash"`
		Name         string          `json:"name"`
		Running      bool            `json:"running"`
		SavedDiffers bool            `json:"saved_differs"`
	}
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	back, err := policy.Parse(got.Policy)
	if err != nil || back.Hash() != want.Hash() || got.Hash != want.Hash() || got.Name != "web" || !got.Running || !got.SavedDiffers {
		t.Fatalf("err %v\n%s", err, &out)
	}
	for _, r := range asked {
		if r.Op != helperipc.OpPolicies {
			t.Errorf("sent %s", r.Op)
		}
	}

	out.Reset()
	if rc := policyCmd([]string{"show", "@web"}, &out, &errb); rc != 0 || out.String() != ShowPolicy(want) || !strings.Contains(errb.String(), "saved for the next start of web is different") {
		t.Errorf("text: rc=%d\n%s%s", rc, &out, &errb)
	}
	// A VM of another user and a VM that does not exist get the same answer.
	for _, args := range [][]string{{"show", "@other"}, {"show", "-json", "@other"}, {"show", "-json", "@Not Valid"}} {
		out.Reset()
		errb.Reset()
		if rc := policyCmd(args, &out, &errb); rc != 1 || out.Len() != 0 || errb.Len() == 0 {
			t.Errorf("%q: rc=%d\n%s%s", args, rc, &out, &errb)
		}
	}
	// A path is always a file, and a bare name is never a VM.
	asked = nil
	dir := filepath.Join(t.TempDir(), "@web")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "p.json"), text, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(filepath.Dir(dir))
	if rc := policyCmd([]string{"show", "-json", "@web/p.json"}, &out, &errb); rc != 0 {
		t.Errorf("a file below a directory that starts with @: %s", &errb)
	}
	policyCmd([]string{"show", "web"}, &out, &errb)
	if len(asked) != 0 {
		t.Errorf("asked the daemon for a file: %+v", asked)
	}
}

// pause and resume send the instance they were given. An empty or malformed
// one is refused: it must never mean "any instance".
func TestPauseSendsTheInstance(t *testing.T) {
	var sent []helperipc.Request
	scriptedDaemon(t, func(r helperipc.Request) helperipc.Response {
		if r.Op != helperipc.OpList {
			sent = append(sent, r)
		}
		return helperipc.Response{}
	})
	for _, op := range []string{helperipc.OpPause, helperipc.OpResume} {
		for _, args := range [][]string{{"-instance", "B00T", "@web"}, {"@web", "-instance=B00T", "-json"}} {
			sent = nil
			var out, errb bytes.Buffer
			if rc := run(append([]string{op}, args...), &out, &errb); rc != 0 || len(sent) != 1 || sent[0].Op != op || sent[0].Name != "web" || sent[0].ExpectedInstance != "B00T" {
				t.Errorf("%s %q: rc=%d sent %+v\n%s", op, args, rc, sent, &errb)
			}
		}
		sent = nil
		var out, errb bytes.Buffer
		if rc := run([]string{op, "@web"}, &out, &errb); rc != 0 || len(sent) != 1 || sent[0].ExpectedInstance != "" {
			t.Errorf("%s: rc=%d sent %+v", op, rc, sent)
		}
		for _, args := range [][]string{{"-instance", "", "@web"}, {"-instance=", "@web"}, {"-instance", "a b", "@web"}, {"@web", "-instance"}, {"@web", "@db"}, {}} {
			sent = nil
			if rc := run(append([]string{op}, args...), &out, &errb); rc != 2 || len(sent) != 0 {
				t.Errorf("%s %q: rc=%d sent %+v", op, args, rc, sent)
			}
		}
	}
}

// disk rm -id sends a removal only when the listed disk has the ID, and
// sends the ID with it. A daemon or helper that knows no disk IDs lists
// none, so it is never asked to delete.
func TestDiskRemoveByID(t *testing.T) {
	disks := []helperipc.DiskInfo{{Name: "box", ID: "DiskOne", Bytes: 1}}
	var removed []helperipc.Request
	scriptedDaemon(t, func(r helperipc.Request) helperipc.Response {
		if r.Op == helperipc.OpDiskRemove {
			removed = append(removed, r)
			return helperipc.Response{}
		}
		return helperipc.Response{Disks: disks}
	})
	rm := func(args ...string) (int, string) {
		var out, errb bytes.Buffer
		return diskCmd(append([]string{"rm", "-y"}, args...), strings.NewReader(""), &out, &errb), errb.String()
	}
	if rc, errb := rm("-id", "DiskOne", "box"); rc != 0 || len(removed) != 1 || removed[0].ExpectedDiskID != "DiskOne" || removed[0].Name != "box" {
		t.Fatalf("rc=%d removed %+v\n%s", rc, removed, errb)
	}
	removed = nil
	for _, bad := range []string{"", "a b", "../x"} {
		if rc, _ := rm("-id", bad, "box"); rc != 2 || len(removed) != 0 {
			t.Errorf("ID %q: rc=%d removed %+v", bad, rc, removed)
		}
	}
	for want, list := range map[string][]helperipc.DiskInfo{
		"not the disk with this ID": {{Name: "box", ID: "DiskTwo"}},
		"no ID to check":            {{Name: "box"}},
		"cannot be read":            {{Name: "box", Unreadable: true}},
		"No disk is available":      nil,
	} {
		disks = list
		if rc, errb := rm("-id", "DiskOne", "box"); rc != 1 || len(removed) != 0 || !strings.Contains(errb, want) {
			t.Errorf("%s: rc=%d removed %+v\n%s", want, rc, removed, errb)
		}
	}
}

// vault rm -id sends the ID with the removal. A wrong ID never removes a
// vault without a check.
func TestVaultRemoveByID(t *testing.T) {
	var sent []helperipc.Request
	scriptedDaemon(t, func(r helperipc.Request) helperipc.Response {
		sent = append(sent, r)
		return helperipc.Response{}
	})
	rm := func(args ...string) int {
		var out, errb bytes.Buffer
		return vaultCmd(append([]string{"rm", "-y"}, args...), &out, &errb)
	}
	if rc := rm("-id", "VaultOne", "box"); rc != 0 || len(sent) != 1 || sent[0].Op != helperipc.OpVaultRemove || sent[0].ExpectedVaultID != "VaultOne" || sent[0].Name != "box" {
		t.Fatalf("rc=%d sent %+v", rc, sent)
	}
	sent = nil
	for _, args := range [][]string{{"-id", "", "box"}, {"-id=", "box"}, {"-id", "a b", "box"}, {"-id", "../x", "box"}} {
		if rc := rm(args...); rc != 2 || len(sent) != 0 {
			t.Errorf("%q: rc=%d sent %+v", args, rc, sent)
		}
	}
}

// image rm -manifest sends a removal only when the listed image is that
// build, and sends the digest with it. A daemon or helper that knows no
// digests lists none, so it is never asked to delete.
func TestImageRemoveByManifest(t *testing.T) {
	one, two := "sha256:"+strings.Repeat("1", 64), "sha256:"+strings.Repeat("2", 64)
	images := []helperipc.ImageInfo{{Name: "other", Manifest: two}, {Name: "lab", Manifest: one}}
	var removed []helperipc.Request
	scriptedDaemon(t, func(r helperipc.Request) helperipc.Response {
		if r.Op == helperipc.OpImageRemove {
			removed = append(removed, r)
			return helperipc.Response{}
		}
		return helperipc.Response{Images: images}
	})
	rm := func(args ...string) (int, string) {
		removed = nil
		var out, errb bytes.Buffer
		return run(append([]string{"image", "rm"}, args...), &out, &errb), errb.String()
	}
	for _, args := range [][]string{{"-y", "-manifest", one, "lab"}, {"lab", "-manifest=" + one, "-y"}} {
		if rc, errb := rm(args...); rc != 0 || len(removed) != 1 || removed[0].ExpectedManifest != one || removed[0].Name != "lab" {
			t.Fatalf("%q: rc=%d removed %+v\n%s", args, rc, removed, errb)
		}
	}
	if rc, errb := rm("-y", "lab", "other"); rc != 0 || len(removed) != 2 || removed[0].ExpectedManifest != "" {
		t.Errorf("by name: rc=%d removed %+v\n%s", rc, removed, errb)
	}
	for _, args := range [][]string{
		{"-y", "-manifest", "", "lab"}, {"-y", "-manifest=", "lab"}, {"-y", "lab", "-manifest"},
		{"-y", "-manifest", one[:70], "lab"}, {"-y", "-manifest", one[len("sha256:"):], "lab"},
		{"-y", "-manifest", one, "lab", "other"}, {"-y", "-manifest", one, "-manifest", one, "lab"}, {"-y", "-manifest", one},
		{"-manifest", one, "lab"}, // no -y and no terminal
	} {
		if rc, _ := rm(args...); rc != 2 || len(removed) != 0 {
			t.Errorf("%q: rc=%d removed %+v", args, rc, removed)
		}
	}
	for want, list := range map[string][]helperipc.ImageInfo{
		"not the build with this manifest": {{Name: "lab", Manifest: two}},
		"no readable manifest":             {{Name: "lab"}},
		"No image is named lab":            nil,
	} {
		images = list
		if rc, errb := rm("-y", "-manifest", one, "lab"); rc != 1 || len(removed) != 0 || !strings.Contains(errb, want) {
			t.Errorf("%s: rc=%d removed %+v\n%s", want, rc, removed, errb)
		}
	}
}
