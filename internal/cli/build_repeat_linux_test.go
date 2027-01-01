package cli

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"scuro/internal/app"
	"scuro/internal/policy"
)

// repeatTest builds from a copy of the recipes, for a user without policies.
type repeatTest struct {
	*testing.T
	root, policies, kernel string
}

func newRepeatTest(t *testing.T) repeatTest {
	t.Helper()
	root, home := t.TempDir(), t.TempDir()
	if err := os.CopyFS(filepath.Join(root, "images"), os.DirFS("../../images")); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	t.Setenv("SCURO_POLICY_PATH", "")
	t.Setenv("SCURO_KERNEL", "")
	for _, name := range []string{"base", "workbench", "debian", "test94", "mine"} {
		if path, err := app.FindPolicy(name, app.PolicyDirs()); err == nil {
			t.Skipf("needs a host without %s", path)
		}
	}
	kernel := filepath.Join(home, "my kernel")
	if err := os.WriteFile(kernel, []byte("k"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Chdir(root)
	return repeatTest{t, root, filepath.Join(home, ".config/scuro/policies"), kernel}
}

func (t repeatTest) build(stdin io.Reader, args ...string) string {
	t.Helper()
	var out, errs bytes.Buffer
	if rc := buildCmd(args, stdin, &out, &errs); rc != 0 {
		t.Fatalf("%q: %d %s%s", args, rc, &out, &errs)
	}
	return out.String()
}

// preview is the plan of a build without what the host and the clock add to it.
func (t repeatTest) preview(args ...string) (plan map[string]any, pol previewPolicy) {
	t.Helper()
	raw := []byte(t.build(strings.NewReader(""), append([]string{"-dry-run", "-json"}, args...)...))
	var p struct {
		Policy previewPolicy `json:"policy_preview"`
	}
	if err := json.Unmarshal(raw, &p); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &plan); err != nil {
		t.Fatal(err)
	}
	return plan, p.Policy
}

// repeated is the command that the build prints, as arguments.
func (t repeatTest) repeated(out string) []string {
	t.Helper()
	_, line, ok := strings.Cut(out, "To repeat it without questions:\n  ")
	line, _, _ = strings.Cut(line, "\n\n")
	words := shellSplit(t.T, strings.ReplaceAll(line, "\\\n    ", ""))
	if !ok || len(words) < 2 || words[0] != "scuro" || words[1] != "build" {
		t.Fatalf("no command to repeat the build: %s", out)
	}
	return words[2:]
}

func TestBuildPreviewAndRepeatKeepThePolicy(t *testing.T) {
	hostExec := func(p *policy.Policy) bool { return p.Network.HostExec }
	anyHost := func(p *policy.Policy) bool { return !p.Network.HostExec && len(p.Network.Egress) > 0 }
	sshd := func(p *policy.Policy) bool { return len(p.Network.Listen) == 1 && p.Boot.TPM == policy.TPMRequired }
	for _, tc := range []struct {
		name string
		args []string
		// What the preview without -y says that the build does about the policy.
		action string
		check  func(*policy.Policy) bool
	}{
		{"recipe", []string{"workbench"}, "template", hostExec},
		{"another name", []string{"-name", "test94", "workbench"}, "template", hostExec},
		{"the name of another recipe", []string{"-name", "workbench", "base"}, "template", anyHost},
		{"a spec file", []string{"-name", "test94", "-spec", "images/workbench/spec.json"}, "template", hostExec},
		{"Debian", []string{"debian"}, "write", sshd},
		{"Debian with another name", []string{"-name", "mine", "debian"}, "write", sshd},
		{"a flag", []string{"workbench", "-memory", "4096", "-allow-read", "example.com:443"}, "write", func(p *policy.Policy) bool {
			return p.Network.HostExec && p.Resources.MemoryMiB == 4096 && len(p.Network.Egress) == 1
		}},
		{"another policy", []string{"workbench", "-policy-from", "images/base/policy.json"}, "write", anyHost},
		{"no policy", []string{"workbench", "-no-policy"}, "none", nil},
		{"no recipe", []string{"-name", "mine", "-package", "git"}, "none", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newRepeatTest(t)
			args := append([]string{"-kernel", r.kernel}, tc.args...)
			_, before := r.preview(args...)
			if before.Action != tc.action {
				t.Errorf("the preview says %q", before.Action)
			}
			plan, built := r.preview(append(args, "-y")...)
			if tc.check != nil && (built.Policy == nil || !tc.check(built.Policy)) {
				t.Errorf("wrong policy: %+v", built)
			}
			if before.Policy != nil && !reflect.DeepEqual(before.Policy, built.Policy) {
				t.Errorf("the preview shows another policy than the build writes: %+v, %+v", before.Policy, built.Policy)
			}
			for _, yes := range [][]string{{"-dry-run", "-y"}, {"-y", "-dry-run=true"}} {
				command := r.repeated(r.build(strings.NewReader(""), append(yes, args...)...))
				if again, _ := r.preview(command...); !reflect.DeepEqual(again, plan) {
					t.Errorf("%q makes another build:\n%v\nwant\n%v", command, again, plan)
				}
			}
		})
	}
}

// A policy of the user comes before the one of a recipe, in each view of the build.
func TestBuildKeepsAnExistingPolicy(t *testing.T) {
	r := newRepeatTest(t)
	p, _, err := policy.Read("images/base/policy.json")
	if err != nil {
		t.Fatal(err)
	}
	p.Name, p.Resources.MemoryMiB = "workbench", 3072
	raw, err := json.Marshal(p)
	path := filepath.Join(r.policies, "workbench.json")
	if err != nil || os.MkdirAll(r.policies, 0o755) != nil || os.WriteFile(path, raw, 0o600) != nil {
		t.Fatal(err)
	}
	args := []string{"-kernel", r.kernel, "workbench"}
	plan, before := r.preview(args...)
	if before.Action != "reuse" || before.Path != path || before.Policy == nil || before.Policy.Resources.MemoryMiB != 3072 {
		t.Errorf("%+v", before)
	}
	out := r.build(strings.NewReader(""), append(args, "-y", "-dry-run")...)
	if !strings.Contains(out, "Policy: the existing "+path) {
		t.Errorf("%s", out)
	}
	for _, command := range [][]string{append(args, "-y"), r.repeated(out)} {
		if again, _ := r.preview(command...); !reflect.DeepEqual(again, plan) {
			t.Errorf("%q makes another build:\n%v\nwant\n%v", command, again, plan)
		}
	}
}

// The answers to the questions are in the command that repeats the build.
func TestRepeatAnAnsweredBuild(t *testing.T) {
	hostExec := func(p previewPolicy, _ string) bool { return p.Policy.Network.HostExec }
	const same = "\n\n\n\n\n\n" // the kernel, the packages, where they are from, the GPU, the workload, the files
	for _, tc := range []struct {
		name    string
		args    []string
		answers string
		want    string // the command, "" when flags cannot do it
		check   func(p previewPolicy, plan string) bool
	}{
		{"the policy of the recipe", []string{"-kernel", "KERNEL", "workbench"}, "\n\n",
			"-y -kernel KERNEL workbench -policy-from ROOT/images/workbench/policy.json", hostExec},
		{"another name", []string{"-kernel", "KERNEL", "-name", "test94", "workbench"}, "\n\n",
			"-y -kernel KERNEL -name test94 workbench -policy-from ROOT/images/workbench/policy.json", hostExec},
		{"no policy", []string{"-kernel", "KERNEL", "workbench"}, "6\n", "-y -kernel KERNEL workbench -no-policy",
			func(p previewPolicy, _ string) bool { return p.Action == "none" }},
		{"a changed policy", []string{"-kernel", "KERNEL", "workbench"}, "5\ny\n\n4096\n\n\n\n\n\n\n",
			"-y -kernel KERNEL workbench -policy-from HOME/.config/scuro/policies/workbench.json", nil},
		{"a new image", []string{"-kernel", "KERNEL", "-name", "mine", "-i"}, "\n\ngit\n\n\n\n\n\ny\n" + "1\n\n3072\n\n\n\n\n\n" + "n\n",
			"-y -name mine -kernel KERNEL -package git -login /scratch -vcpus 2 -memory 3072 -listen 22:host",
			func(p previewPolicy, _ string) bool {
				return p.Policy.Resources.MemoryMiB == 3072 && len(p.Policy.Network.Listen) == 1
			}},
		{"a saved recipe", nil, "4\ny\n\nKERNEL\n" + "\n\n\n\n\n\n\n" + "\n\n" + "n\n",
			"-y workbench -kernel KERNEL -policy-from ROOT/images/workbench/policy.json", hostExec},
		{"more packages in a recipe", []string{"-kernel", "KERNEL", "-i", "workbench"}, "\n\ngit tmux\n\n\n\n\n\n\n" + "\n\n",
			"-y -name workbench -kernel KERNEL -package git -package tmux -workload images/workbench/workload.json -login /scratch -policy-from ROOT/images/workbench/policy.json",
			func(p previewPolicy, plan string) bool {
				return p.Policy.Network.HostExec && strings.Contains(plan, `"tmux"`)
			}},
		{"another name for Debian", []string{"-kernel", "KERNEL", "-i", "debian"}, "mine\n" + same + "\n\n\n\n\n\n", "", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newRepeatTest(t)
			person, tty := openPTY(t)
			go io.Copy(io.Discard, person) // the echo
			names := strings.NewReplacer("KERNEL", r.kernel, "ROOT", r.root, "HOME", os.Getenv("HOME"))
			if _, err := io.WriteString(person, names.Replace(tc.answers)+"\x04"); err != nil {
				t.Fatal(err)
			}
			args := []string{"-dry-run"}
			for _, arg := range tc.args {
				args = append(args, names.Replace(arg))
			}
			done := make(chan string, 1)
			go func() {
				var out, errs bytes.Buffer
				if rc := buildCmd(args, tty, &out, &errs); rc != 0 {
					t.Errorf("%d %s", rc, &errs)
				}
				done <- out.String()
			}()
			var out string
			select {
			case out = <-done:
			case <-time.After(20 * time.Second):
				t.Fatal("the questions did not end")
			}
			if tc.want == "" {
				if !strings.Contains(out, "save these answers with -save") {
					t.Errorf("%s", out)
				}
				return
			}
			command := r.repeated(out)
			if got, want := strings.Join(command, " "), names.Replace(tc.want); got != want {
				t.Errorf("got  %s\nwant %s\n%s", got, want, out)
			}
			if onlyBuilt := "This command needs the policy file"; strings.Contains(out, onlyBuilt) != (tc.check == nil) {
				t.Errorf("%q: %s", onlyBuilt, out)
			}
			if tc.check == nil {
				return
			}
			plan, p := r.preview(command...)
			if raw, err := json.Marshal(plan); err != nil || !tc.check(p, string(raw)) {
				t.Errorf("%s", raw)
			}
		})
	}
}
