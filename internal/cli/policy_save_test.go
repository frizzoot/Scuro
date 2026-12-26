package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"scuro/internal/policy"
)

// policy save writes the policy of a VM, with its own name, to a new file.
// image.name and the Image row name the VM's image, which can differ from
// the VM's name, so create -from FILE makes the same VM.
func TestPolicySaveWritesTheVMsPolicy(t *testing.T) {
	f := newFakeVMs(t)
	f.saved["project"] = "debian"
	file := filepath.Join(t.TempDir(), "project.json")
	var out, errb bytes.Buffer
	if rc := policySaveCmd([]string{"project", file}, &out, &errb); rc != 0 {
		t.Fatalf("rc %d\n%s", rc, errb.String())
	}
	p, err := policy.Load(file)
	if err != nil || p.Name != "project" || !p.Network.HostExec || p.Image.Name != "debian" {
		t.Fatalf("%v %+v", err, p)
	}
	if tpl, err := loadTemplate(file, ""); err != nil || tpl.image != "debian" {
		t.Errorf("create -from the saved file boots %q: %v", tpl.image, err)
	}
	if !strings.Contains(out.String(), "OK: Saved the policy of project") || !hasRow(out.String(), "Image", "debian") {
		t.Errorf("output:\n%s", out.String())
	}
	before, _ := os.ReadFile(file)
	for name, args := range map[string][]string{
		"existing file": {"project", file},
		"unknown VM":    {"other", filepath.Join(t.TempDir(), "other.json")},
	} {
		out.Reset()
		errb.Reset()
		if rc := policySaveCmd(args, &out, &errb); rc != 1 {
			t.Errorf("%s: rc %d\n%s", name, rc, errb.String())
		}
	}
	if after, _ := os.ReadFile(file); !bytes.Equal(before, after) {
		t.Error("an existing file was replaced")
	}
	if rc := policySaveCmd([]string{"project"}, &out, &errb); rc != 2 {
		t.Errorf("usage rc %d", rc)
	}
}
