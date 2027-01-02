package cli

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"scuro/internal/app"
	"scuro/internal/imagebuild"
	"scuro/internal/policy"
	"scuro/internal/workload"
)

func srcTree(t *testing.T) (root, kernel string) {
	root = t.TempDir()
	os.MkdirAll(filepath.Join(root, "images/mkosi"), 0o755)
	os.WriteFile(filepath.Join(root, "images/mkosi/mkosi.conf"), []byte("Release=x\n"), 0o644)
	kernel = filepath.Join(root, "vmlinuz")
	os.WriteFile(kernel, []byte("k"), 0o644)
	return
}

func TestBuildListEmptyJSON(t *testing.T) {
	root, _ := srcTree(t)
	var out, errs bytes.Buffer
	rc := buildCmd([]string{"-root", root, "-list", "-json"}, strings.NewReader(""), &out, &errs)
	var reply struct {
		Schema  int           `json:"schema_version"`
		Recipes []buildRecipe `json:"recipes"`
	}
	if rc != 0 || errs.Len() != 0 || json.Unmarshal(out.Bytes(), &reply) != nil ||
		reply.Schema != 1 || reply.Recipes == nil || len(reply.Recipes) != 0 {
		t.Fatalf("expected an empty recipe array: exit %d, %s%s", rc, &out, &errs)
	}
}

func TestBuildPreviewCompressionWarnings(t *testing.T) {
	for _, tc := range []struct {
		requested, codec string
		warnings         []string
	}{
		{"lz4", "lz4", []string{}},
		{"zstd", "zstd", []string{}},
		{"none", "none", []string{}},
		{"zstd", "none", []string{"Using uncompressed EROFS because the selected kernel has no verified zstd support"}},
	} {
		t.Run(tc.requested+"/"+tc.codec, func(t *testing.T) {
			p := buildPreview{Requested: tc.requested, Compression: tc.codec, Warnings: []string{}}
			var out, errs bytes.Buffer
			var result struct {
				Warnings []string `json:"warnings"`
			}
			if err := p.write(&out, &errs); err != nil || errs.Len() != 0 || json.Unmarshal(out.Bytes(), &result) != nil ||
				result.Warnings == nil || !slices.Equal(result.Warnings, tc.warnings) {
				t.Fatalf("want warnings %q, got %s%s: %v", tc.warnings, &out, &errs, err)
			}
		})
	}
}

func TestPackagedDefaultWorkloadMatchesSource(t *testing.T) {
	root := "../.."
	packaged, err := workload.Load(filepath.Join(root, "images/base/workload.json"))
	if err != nil {
		t.Fatal(err)
	}
	source, err := workload.Load(filepath.Join(root, imagebuild.MkosiDir, "mkosi.extra/etc/scuro/workload.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(packaged, source) {
		t.Fatal("Base workload differs from the default source workload")
	}
}

func TestBuildDryRunFromFlags(t *testing.T) {
	root, kernel := srcTree(t)
	t.Setenv("SCURO_KERNEL", "/absent-environment-kernel") // explicit flag wins
	var out, errb bytes.Buffer
	rc := buildCmd([]string{"-root", root, "-y", "-dry-run", "-name", "demo", "-kernel", kernel,
		"-package", "curl", "-repo", "non-free", "-compress", "zstd", "-save"}, strings.NewReader(""), &out, &errb)
	if rc != 0 {
		t.Fatalf("rc=%d out=%s err=%s", rc, out.String(), errb.String())
	}
	if !strings.Contains(out.String(), "-package curl") || !strings.Contains(out.String(), "Dry run") || !strings.Contains(out.String(), "-compress zstd") {
		t.Errorf("out: %s", out.String())
	}
	// The saved spec builds the same thing, and flags add to it.
	spec := filepath.Join(root, "images/demo/spec.json")
	s, err := imagebuild.LoadSpec(spec)
	if err != nil || s.Name != "demo" || len(s.Packages) != 1 || s.Repos[0] != "non-free" {
		t.Fatalf("saved spec %+v, %v", s, err)
	}
	out.Reset()
	rc = buildCmd([]string{"-root", root, "-y", "-dry-run", "-package", "git", "demo"}, strings.NewReader(""), &out, &errb)
	if rc != 0 || !strings.Contains(out.String(), "packages     curl git") || !strings.Contains(out.String(), " -package git demo\n") {
		t.Fatalf("rc=%d out=%s err=%s", rc, out.String(), errb.String())
	}
}

func TestBuildGPUSelectionOverridesTemplate(t *testing.T) {
	root, kernel := srcTree(t)
	t.Setenv("HOME", t.TempDir())
	t.Setenv("SCURO_POLICY_PATH", "")
	base := []string{"-root", root, "-y", "-dry-run", "-name", "demo", "-kernel", kernel}
	for _, tt := range []struct {
		name, selection, want, omit string
		flags                       []string
	}{
		{"choose card", `"devices":["0000:01:00.0"]`, "-gpu-card auto", "-gpu-device", []string{"-gpu-card", "auto"}},
		{"choose devices", `"card":"auto"`, "-gpu-device 0000:02:00.1", "-gpu-card", []string{"-gpu-device", "0000:02:00.0", "-gpu-device", "0000:02:00.1"}},
		{"replace devices", `"devices":["0000:01:00.0"]`, "-gpu-device 0000:02:00.0", "0000:01:00.0", []string{"-gpu-device", "0000:02:00.0"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			template := filepath.Join(t.TempDir(), "template.json")
			data := `{"version":1,"name":"template","image":{"min_tier":"native"},"resources":{"vcpus":2,"memory_mib":1024},"gpu":{"mode":"vfio",` + tt.selection + `}}`
			if err := os.WriteFile(template, []byte(data), 0o644); err != nil {
				t.Fatal(err)
			}
			args := append(append([]string{}, base...), "-policy-from", template)
			args = append(args, tt.flags...)
			var out, stderr bytes.Buffer
			if rc := buildCmd(args, strings.NewReader(""), &out, &stderr); rc != 0 ||
				!strings.Contains(out.String(), tt.want) || strings.Contains(out.String(), tt.omit) {
				t.Fatalf("status %d, stdout %s, stderr %s", rc, &out, &stderr)
			}
		})
	}
	var out, stderr bytes.Buffer
	args := append(base, "-gpu-card", "auto", "-gpu-device", "0000:02:00.0")
	if rc := buildCmd(args, strings.NewReader(""), &out, &stderr); rc == 0 ||
		!strings.Contains(stderr.String(), "either -gpu-card or -gpu-device") {
		t.Fatalf("status %d, stdout %s, stderr %s", rc, &out, &stderr)
	}
}

func TestBuildManagedSpecAllowsExplicitCustomEnvironment(t *testing.T) {
	root, kernel := srcTree(t)
	t.Setenv("SCURO_KERNEL", kernel)
	path := filepath.Join(root, "managed.json")
	if err := os.WriteFile(path, []byte(`{"name":"demo","kernel":"cpu"}`), 0644); err != nil {
		t.Fatal(err)
	}
	var out, errb bytes.Buffer
	if rc := buildCmd([]string{"-root", root, "-y", "-dry-run", "-spec", path}, strings.NewReader(""), &out, &errb); rc != 0 {
		t.Fatalf("explicit custom environment did not override shipped managed default: %d %s", rc, &errb)
	}
}

// A file that a session left for this build goes away with it, and no other one does.
func TestBuildDeletesKeptSpec(t *testing.T) {
	root, kernel := srcTree(t)
	t.Setenv("SCURO_KERNEL", kernel)
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	kept, own := filepath.Join(keptFiles(), "file-1", "spec.json"), filepath.Join(t.TempDir(), "spec.json")
	for _, path := range []string{kept, own} {
		if err := errors.Join(os.MkdirAll(filepath.Dir(path), 0o700), os.WriteFile(path, []byte(`{"name":"demo","kernel":"cpu"}`), 0o600)); err != nil {
			t.Fatal(err)
		}
	}
	build := func(args ...string) string {
		t.Helper()
		var out, errb bytes.Buffer
		if rc := buildCmd(append([]string{"-root", root, "-y"}, args...), strings.NewReader(""), &out, &errb); (rc == 0) != slices.Contains(args, "-dry-run") {
			t.Fatalf("%v: %d %s %s", args, rc, &out, &errb)
		}
		return out.String()
	}
	// The review comes before the build. No later build can have the file.
	if out := build("-dry-run", "-spec", kept); strings.Contains(out, "To repeat it") {
		t.Error(out)
	}
	if out := build("-dry-run", "-spec", own); !strings.Contains(out, "To repeat it") {
		t.Error(out)
	}
	if _, err := os.Stat(kept); err != nil {
		t.Error(err)
	}
	for _, path := range []string{kept, own} {
		build("-spec", path, "-name", "Not valid")
	}
	if _, err := os.Stat(filepath.Dir(kept)); !os.IsNotExist(err) {
		t.Error("the file is still there", err)
	}
	if _, err := os.Stat(own); err != nil {
		t.Error(err)
	}
}

func TestBuildNoInputMissing(t *testing.T) {
	root, _ := srcTree(t)
	var out, errb bytes.Buffer
	if rc := buildCmd([]string{"-root", root, "-y", "-dry-run"}, strings.NewReader(""), &out, &errb); rc != 1 ||
		!strings.Contains(errb.String(), "No image name") {
		t.Fatalf("rc=%d err=%s", rc, errb.String())
	}
}

func TestBuildBadChecksumFails(t *testing.T) {
	root, kernel := srcTree(t)
	prog := filepath.Join(root, "p")
	os.WriteFile(prog, []byte("x"), 0o755)
	var out, errb bytes.Buffer
	rc := buildCmd([]string{"-root", root, "-y", "-dry-run", "-name", "a", "-kernel", kernel,
		"-file", prog + ":/usr/bin/p:" + strings.Repeat("0", 64)}, strings.NewReader(""), &out, &errb)
	if rc != 1 || !strings.Contains(errb.String(), "checksum") {
		t.Fatalf("rc=%d err=%s", rc, errb.String())
	}
}

func TestParseFileFlag(t *testing.T) {
	f, err := parseFileFlag("/a:/b:" + strings.Repeat("a", 64))
	if err != nil || f.Src != "/a" || f.Dest != "/b" || len(f.SHA256) != 64 {
		t.Errorf("%+v %v", f, err)
	}
	if _, err := parseFileFlag("nodest"); err == nil {
		t.Error("accepted")
	}
}

func newAsker(in string) (*prompter, *bytes.Buffer) {
	var out bytes.Buffer
	return &prompter{in: bufio.NewReader(strings.NewReader(in)), out: &out}, &out
}

func TestAskSpecFresh(t *testing.T) {
	root := t.TempDir()
	t.Setenv("HOME", t.TempDir())
	t.Setenv("SCURO_KERNEL", "")
	d := filepath.Join(root, "build/nvidia/595.99.02")
	os.MkdirAll(d, 0o755)
	os.WriteFile(filepath.Join(d, "nvidia.ko"), nil, 0o644)
	os.WriteFile(filepath.Join(d, "nvidia-uvm.ko"), nil, 0o644)
	os.MkdirAll(filepath.Join(root, "images/gpu"), 0o755)
	os.WriteFile(filepath.Join(root, "images/gpu/workload-x.json"), []byte("{}"), 0o644)
	k := filepath.Join(root, "vmlinuz")
	os.WriteFile(k, []byte("k"), 0o644)
	os.MkdirAll(filepath.Join(root, "images/mkosi"), 0o755)
	os.WriteFile(filepath.Join(root, "images/mkosi/mkosi.conf"), []byte("[Content]\nPackages=\n        curl\n        e2fsprogs\n"), 0o644)
	// name (bad, then good), kernel path (missing, then real), packages (bad, good),
	// components 2, GPU 2, workload 2, no files, no dirs, ssh yes
	in := "Bad Name\nllm\n/nope\n" + k + "\nBAD!\ncurl git\n2\n2\n2\nn\nn\ny\n"
	pr, out := newAsker(in)
	s := &imagebuild.Spec{}
	if err := askSpec(pr, s, askEnv{root: root, installedDir: filepath.Join(root, "none")}, false); err != nil {
		t.Fatal(err)
	}
	if s.Name != "llm" || s.Kernel != k || len(s.Packages) != 2 || s.Repos[0] != "non-free" ||
		s.NVIDIA != "595.99.02" || s.Workload != "images/gpu/workload-x.json" || s.LoginHome != "/scratch" {
		t.Errorf("%+v", s)
	}
	for _, want := range []string{"What should the image be called?", "Which kernel should the VM boot?", "NVIDIA 595.99.02",
		"images/gpu/workload-x.json", "not a valid name", "no such kernel file", "Already included", "from the Debian snapshot"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, out.String())
		}
	}
}

func TestAskSpecStartsFromSavedSpec(t *testing.T) {
	root, kernel := srcTree(t)
	os.MkdirAll(filepath.Join(root, "images/box"), 0o755)
	os.WriteFile(filepath.Join(root, "images/box/spec.json"),
		[]byte(`{"version":1,"name":"box","kernel":"`+kernel+`","packages":["git"]}`), 0o644)
	pr, out := newAsker("2\nn\n") // saved spec box, change nothing
	s := &imagebuild.Spec{}
	load := func(recipe string) error {
		loaded, err := imagebuild.LoadSpec(filepath.Join(root, "images", recipe, "spec.json"))
		*s = *loaded
		return err
	}
	if err := askSpec(pr, s, askEnv{root: root, installedDir: filepath.Join(root, "none"), load: load}, false); err != nil {
		t.Fatal(err)
	}
	if s.Name != "box" || s.Packages[0] != "git" || !strings.Contains(out.String(), "saved spec box") {
		t.Errorf("%+v\n%s", s, out.String())
	}
}

func TestAskSpecListsInstalledNames(t *testing.T) {
	root, kernel := srcTree(t)
	inst := filepath.Join(root, "inst")
	os.MkdirAll(filepath.Join(inst, "pi-box"), 0o755)
	os.WriteFile(filepath.Join(inst, "pi-box/manifest.sig"), nil, 0o644)
	pr, out := newAsker("") // end of input: only defaults
	s := &imagebuild.Spec{Kernel: kernel}
	askSpec(pr, s, askEnv{root: root, installedDir: inst}, false)
	if !strings.Contains(out.String(), "Already installed") || !strings.Contains(out.String(), "pi-box") {
		t.Errorf("%s", out.String())
	}
}

func TestDescribeSpec(t *testing.T) {
	d := describeSpec("", &imagebuild.Spec{Name: "a", Kernel: "/k", NVIDIA: "595.99.02"})
	if !strings.Contains(d, "yes, NVIDIA 595.99.02") || !strings.Contains(d, "packages") {
		t.Error(d)
	}
	for want, spec := range map[string]imagebuild.Spec{
		"no":                              {},
		"no, the image has no SSH server": {LoginHome: "/scratch", Packages: []string{"git"}},
		"yes, home /scratch":              {LoginHome: "/scratch", Packages: []string{"openssh-server"}},
		"yes, home /home/dev":             {LoginHome: "/home/dev", Trees: []string{"/srv/files"}},
	} {
		if d := describeSpec("", &spec); !strings.HasSuffix(d, "  ssh login    "+want) {
			t.Errorf("want %q:\n%s", want, d)
		}
	}
}

func TestBuildFlagsAfterName(t *testing.T) {
	root, kernel := srcTree(t)
	var out, errb bytes.Buffer
	rc := buildCmd([]string{"demo", "-root", root, "-y", "-dry-run", "-kernel", kernel, "-no-policy"},
		strings.NewReader(""), &out, &errb)
	if rc != 0 {
		t.Fatalf("rc=%d stderr=%s", rc, errb.String())
	}
	rc = buildCmd([]string{"a", "b", "-root", root, "-y", "-dry-run"}, strings.NewReader(""), &out, &errb)
	if rc == 0 {
		t.Fatal("two names were accepted")
	}
}

func TestBuildKernelChoiceRespectsOverridesAndGPURequirements(t *testing.T) {
	for _, tc := range []struct {
		kernel, nvidia, custom string
		explicit               bool
		want                   string
	}{
		{"", "", "", false, "cpu"},
		{"", "595.99.02", "", false, "gpu"},
		{"cpu", "595.99.02", "", false, "gpu"},
		{"cpu", "595.99.02", "", true, "cpu"},
		{"cpu", "595.99.02", "/custom", false, "/custom"},
		{"gpu", "595.99.02", "/custom", true, "gpu"},
		{"/explicit", "595.99.02", "/custom", false, "/explicit"},
	} {
		if got := chooseBuildKernel(tc.kernel, tc.nvidia, tc.custom, tc.explicit); got != tc.want {
			t.Errorf("%+v: got %s", tc, got)
		}
	}
}

func TestDebianBuildUsesShippedPolicy(t *testing.T) {
	root, kernel := srcTree(t)
	t.Setenv("HOME", t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	// A policy directory that holds the shipped debian policy.
	policyDir := t.TempDir()
	if data, err := os.ReadFile("../../images/debian/policy.json"); err != nil || os.WriteFile(filepath.Join(policyDir, "debian.json"), data, 0o644) != nil {
		t.Fatal(err)
	}
	t.Setenv("SCURO_POLICY_PATH", "")
	if path, err := app.FindPolicy("debian", app.PolicyDirs()); err == nil {
		t.Skipf("fresh-policy case needs a host without %s", path)
	}
	for _, name := range []string{"images/debian/spec.json", "images/mkosi/mkosi.conf",
		"images/debian/workload.json", "images/debian/policy.json"} {
		data, err := os.ReadFile(filepath.Join("..", "..", name))
		if err != nil {
			t.Fatal(err)
		}
		dest := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dest, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Join(root, "images/debian/tree"), 0o755); err != nil {
		t.Fatal(err)
	}

	var out, errb bytes.Buffer
	args := []string{"debian", "-root", root, "-kernel", kernel, "-y", "-dry-run"}
	if rc := buildCmd(args, strings.NewReader(""), &out, &errb); rc != 0 {
		t.Fatalf("rc=%d, stdout=%s, stderr=%s", rc, &out, &errb)
	}
	for _, want := range []string{"Policy, written to", "Debian trixie into the vault", "host user's key at first start", "2048 MiB", "6144 MiB, TPM-sealed", "On, required", "deb.debian.org", "22:host"} {
		if !strings.Contains(strings.ToLower(out.String()), strings.ToLower(want)) {
			t.Errorf("missing %q in %s", want, &out)
		}
	}

	t.Setenv("SCURO_POLICY_PATH", policyDir)
	out.Reset()
	if rc := buildCmd(args, strings.NewReader(""), &out, &errb); rc != 0 ||
		!strings.Contains(out.String(), "Policy: the existing ") {
		t.Fatalf("existing policy was not selected: rc=%d, stdout=%s, stderr=%s", rc, &out, &errb)
	}
}

func TestBuildPortableBackendPreview(t *testing.T) {
	root := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(root, "empty-config"))
	t.Setenv("SCURO_KERNEL", "/custom-from-env")
	dir := filepath.Join(root, "images/base")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	write := func(path, contents string) {
		t.Helper()
		p := filepath.Join(root, path)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(contents), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("images/mkosi/mkosi.conf", "Release=trixie\nSnapshot=20261227T000000Z\nSourceDateEpoch=1798329600\nPackages=\n    curl\n")
	write("images/base/spec.json", `{"version":1,"name":"base","kernel":"cpu","workload":"base"}`)
	write("images/base/workload.json", `{"argv":["/usr/bin/sleep","infinity"],"uid":1000,"gid":1000}`)
	call := func(args ...string) (int, string, string) {
		t.Helper()
		var out, errb bytes.Buffer
		rc := buildCmd(append([]string{"-root", root, "-backend", "builder"}, args...), strings.NewReader(""), &out, &errb)
		return rc, out.String(), errb.String()
	}
	rc, raw, errs := call("base", "-dry-run", "-json", "-no-policy")
	var plan struct {
		Backend       string `json:"backend"`
		Available     bool   `json:"backend_available"`
		Source        string `json:"builder_source"`
		Security      string `json:"builder_security_source"`
		Workload      previewWorkload
		BuilderPolicy *policy.Policy `json:"builder_policy"`
	}
	if rc != 0 || errs != "" || json.Unmarshal([]byte(raw), &plan) != nil || plan.Backend != "builder" ||
		!plan.Available || plan.Source != "https://snapshot.debian.org/archive/debian/20261227T000000Z/" ||
		plan.Security != "https://snapshot.debian.org/archive/debian-security/20261227T000000Z/" ||
		plan.Workload.UID != 1000 || plan.BuilderPolicy == nil {
		t.Fatalf("portable preview: %d %s %s", rc, raw, errs)
	}
	// The plan of a release without security updates has no such archive.
	for _, release := range []string{"sid", "unstable"} {
		rc, raw, errs := call("base", "-dry-run", "-json", "-no-policy", "-release", release)
		if rc != 0 || errs != "" || !strings.Contains(raw, `"builder_source"`) || strings.Contains(raw, "builder_security_source") {
			t.Fatalf("preview of %s: %d %s %s", release, rc, raw, errs)
		}
	}
	vm := plan.BuilderPolicy
	if vm.Image.Name != "debian" || vm.Image.RollbackProtection != policy.RollbackRequired ||
		vm.Boot.TPM != policy.TPMRequired || vm.Resources.VaultSeal != "" || vm.Resources.VaultMiB <= 0 ||
		vm.GPU.Mode != "none" || vm.Network.SecureChannel != policy.SecureRequired || !vm.Network.HostExec ||
		len(vm.Network.Egress) != 2 || len(vm.Network.Listen)+len(vm.Network.Routes)+len(vm.Network.Remote) != 0 {
		t.Fatalf("unexpected builder policy: %+v", vm)
	}
	for i, host := range []string{"deb.debian.org", "snapshot.debian.org"} {
		rule := vm.Network.Egress[i]
		if rule.Host != host || rule.Access != policy.AccessReadOnly || !slices.Equal(rule.Ports, []int{443}) || rule.Internal {
			t.Fatalf("unexpected builder egress: %+v", rule)
		}
	}
	rc, changed, errs := call("base", "-dry-run", "-json", "-allow-full", "example.com:443")
	var other struct {
		Policy        previewPolicy  `json:"policy_preview"`
		BuilderPolicy *policy.Policy `json:"builder_policy"`
	}
	if rc != 0 || errs != "" || json.Unmarshal([]byte(changed), &other) != nil ||
		other.Policy.Policy == nil || len(other.Policy.Policy.Network.Egress) != 1 ||
		other.Policy.Policy.Network.Egress[0].Host != "example.com" || !reflect.DeepEqual(other.BuilderPolicy, vm) {
		t.Fatalf("output policy changed the builder policy: %d %s %s", rc, changed, errs)
	}
	for _, tc := range []struct {
		args  []string
		saves bool
	}{
		{nil, true},
		{[]string{"-no-remember"}, false},
		{[]string{"-no-install"}, false},
		{[]string{"-name", "mine"}, false},
		{[]string{"-name", "mine", "-remember"}, true},
	} {
		rc, raw, errs := call(append([]string{"base", "-dry-run", "-json", "-no-policy"}, tc.args...)...)
		var plan struct {
			Saves *bool `json:"saves_recipe"`
		}
		if rc != 0 || json.Unmarshal([]byte(raw), &plan) != nil || plan.Saves == nil || *plan.Saves != tc.saves {
			t.Errorf("%v: %d %s %s", tc.args, rc, raw, errs)
		}
	}
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"base", "-dry-run", "-save"}, "does not support -save"},
		{[]string{"base", "-download-only"}, "does not support -save"},
		{[]string{"base", "-i"}, "does not support -save"},
		{[]string{"base", "-dry-run", "-json", "-unpinned"}, "pinned Debian snapshot"},
		{[]string{"base", "-dry-run", "-json", "-kernel", "/absent"}, "signed CPU kernel"},
		{[]string{"base", "-dry-run", "-json", "-workload", "/absent"}, "select base or workbench"},
		{[]string{"base", "-dry-run", "-json", "-file", "/absent:/app"}, "cannot copy host files"},
	} {
		rc, out, errs := call(tc.args...)
		if rc != 1 || out != "" || !strings.Contains(errs, tc.want) {
			t.Errorf("%v: %d %s %s", tc.args, rc, out, errs)
		}
	}
	for _, tc := range []struct{ args, name, programs string }{
		{"base", "base", "amd64"},
		{"base -arch amd64", "base", "amd64"},
		{"base -arch arm64", "base-arm64", "arm64"},
		{"base -arch arm64 -name arm", "arm", "arm64"},
		{"-name arm -arch arm64", "arm", "arm64"},
	} {
		rc, raw, errs := call(append(strings.Fields(tc.args), "-dry-run", "-json", "-y")...)
		var plan struct {
			Name, Architecture, Programs string
			Saves                        bool          `json:"saves_recipe"`
			Policy                       previewPolicy `json:"policy_preview"`
		}
		if rc != 0 || json.Unmarshal([]byte(raw), &plan) != nil || plan.Name != tc.name || plan.Programs != tc.programs || plan.Architecture != "amd64" ||
			plan.Policy.Policy == nil || plan.Policy.Policy.Name != tc.name || plan.Saves == strings.Contains(tc.args, "-name") {
			t.Errorf("%s: %d %s %s", tc.args, rc, raw, errs)
		}
	}
	if rc, out, errs := call("base", "-arch", "arm64", "-dry-run", "-y"); rc != 0 || !strings.Contains(out, "programs     arm64, translated in the VM") ||
		!strings.Contains(out, "scuro build -y -root "+root+" -backend builder base -arch arm64\n") {
		t.Errorf("text: %d %s %s", rc, out, errs)
	}
	if rc, _, errs := call("base", "-arch", "aarch64", "-dry-run"); rc != 1 || !strings.Contains(errs, "-arch must be amd64 or arm64") {
		t.Errorf("another name: %d %s", rc, errs)
	}
	// It is the only backend that can do this, so nobody has to name it.
	var armOut, armErr bytes.Buffer
	if rc := buildCmd([]string{"-root", root, "base", "-arch", "arm64", "-dry-run", "-json"}, strings.NewReader(""), &armOut, &armErr); rc != 0 || !strings.Contains(armOut.String(), `"backend": "builder"`) {
		t.Errorf("without -backend: %d %s %s", rc, armOut.String(), armErr.String())
	}
	for _, args := range []string{"-backend mkosi", "-save", "-download-only", "-i"} {
		armErr.Reset()
		if rc := buildCmd(append([]string{"-root", root, "base", "-arch", "arm64"}, strings.Fields(args)...), strings.NewReader(""), &armOut, &armErr); rc != 1 || !strings.Contains(armErr.String(), "Only the isolated builder makes") {
			t.Errorf("%s: %d %s", args, rc, armErr.String())
		}
	}
	if _, err := os.Stat(filepath.Join(root, "empty-config")); !os.IsNotExist(err) {
		t.Fatalf("portable preview wrote config: %v", err)
	}
	var noKernel bytes.Buffer
	missing := buildPreview{
		Name: "base", Backend: "builder", Architecture: "amd64", Compression: "none", Requested: "lz4",
		kernelUnavailable: true, Packages: []string{}, Warnings: []string{"signed cpu kernel: missing"},
		Kernel: previewKernel{Kind: "cpu", EROFSZip: []string{}}, Policy: previewPolicy{Action: "none"},
	}
	if err := missing.write(&noKernel, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(noKernel.String(), "Using uncompressed EROFS") {
		t.Fatalf("redundant compression warning when kernel is unavailable: %s", noKernel.String())
	}
}

// Outside a source tree, -dry-run shows a build with the files of the package.
func TestBuildPreviewFromAPackage(t *testing.T) {
	was := packageDir
	defer func() { packageDir = was }()
	packageDir = t.TempDir()
	t.Setenv("HOME", t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("SCURO_POLICY_PATH", "")
	kernel := filepath.Join(t.TempDir(), "vmlinuz")
	os.WriteFile(kernel, []byte("k"), 0o644)
	repo, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	t.Chdir(t.TempDir())
	build := func(args ...string) (int, string, string) {
		var out, errb bytes.Buffer
		rc := buildCmd(append(args, "-kernel", kernel, "-y"), strings.NewReader(""), &out, &errb)
		return rc, out.String(), errb.String()
	}
	if rc, _, errs := build("workbench", "-dry-run"); rc != 1 || !strings.Contains(errs, "No Scuro source or release tree") {
		t.Fatalf("without a package: %d %s", rc, errs)
	}

	for _, recipe := range []string{"base", "workbench"} {
		dir := filepath.Join(packageDir, "images", recipe)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"spec.json", "workload.json", "policy.json"} {
			data, err := os.ReadFile(filepath.Join(repo, "images", recipe, name))
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, name), data, 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	defaults, err := imagebuild.PackageDefaults(filepath.Join(repo, "images/mkosi/mkosi.conf"))
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(packageDir, imagebuild.DefaultsFile), defaults, 0o644)

	rc, packaged, errs := build("workbench", "-dry-run")
	if rc != 0 || !strings.Contains(packaged, "ripgrep") || !strings.Contains(packaged, "Debian trixie, archive of 2") || !strings.Contains(packaged, "Nothing was built") {
		t.Fatalf("%d %s %s", rc, packaged, errs)
	}
	if rc, source, errs := build("workbench", "-dry-run", "-root", repo); rc != 0 || strings.Replace(source, " -root "+repo, "", 1) != packaged {
		t.Errorf("a source tree shows another build: %d %s\n%s\nwant\n%s", rc, errs, source, packaged)
	}
	if rc, _, errs := build("workbench"); rc != 1 || !strings.Contains(errs, "signed CPU kernel") {
		t.Errorf("live non-portable package build: %d %s", rc, errs)
	}
	for _, args := range [][]string{{"workbench", "-dry-run", "-save"}, {"-name", "mine", "-download-only"}} {
		if rc, _, errs := build(args...); rc != 1 || !strings.Contains(errs, "source checkout") {
			t.Errorf("%q: %d %s", args, rc, errs)
		}
	}
	if rc, _, errs := build("debian", "-dry-run"); rc != 1 || !strings.Contains(errs, "It has these: base, workbench") {
		t.Errorf("%d %s", rc, errs)
	}
	if names := completionResources("build-spec", completionState{}); !slices.Equal(names, []string{"base", "workbench"}) {
		t.Errorf("completion: %q", names)
	}
	call := func(args ...string) (int, string, string) {
		var out, errb bytes.Buffer
		rc := buildCmd(args, strings.NewReader(""), &out, &errb)
		return rc, out.String(), errb.String()
	}
	rc, list, errs := call("-list", "-json")
	var listing struct {
		Schema  int           `json:"schema_version"`
		Recipes []buildRecipe `json:"recipes"`
	}
	if rc != 0 || errs != "" || json.Unmarshal([]byte(list), &listing) != nil ||
		listing.Schema != 1 || len(listing.Recipes) != 2 || listing.Recipes[0].Name != "base" || listing.Recipes[1].Name != "workbench" {
		t.Fatalf("recipe list: %d %s %s", rc, list, errs)
	}
	rc, rows, errs := call("-list")
	lines := strings.Split(strings.TrimRight(rows, "\n"), "\n")
	if rc != 0 || errs != "" || len(lines) != len(listing.Recipes) {
		t.Fatalf("unexpected text list: exit %d, %s%s", rc, rows, errs)
	}
	column := strings.Index(lines[0], listing.Recipes[0].Description)
	for i, line := range lines {
		if column == -1 || strings.Index(line, listing.Recipes[i].Description) != column {
			t.Errorf("recipe descriptions are misaligned:\n%s", rows)
		}
	}
	for _, recipe := range listing.Recipes {
		rc, raw, errs := call(recipe.Name, "-dry-run", "-json", "-kernel", kernel, "-compress", "zstd", "-package", "curl")
		var p struct {
			Schema                                        int `json:"schema_version"`
			Name, Backend, Release, Snapshot, Compression string
			Available                                     bool  `json:"backend_available"`
			Epoch                                         int64 `json:"source_date_epoch"`
			Packages, Warnings                            []string
			Kernel                                        previewKernel
			Signing                                       previewSigning
			Workload                                      previewWorkload
			Policy                                        previewPolicy `json:"policy_preview"`
		}
		if rc != 0 || errs != "" || json.Unmarshal([]byte(raw), &p) != nil {
			t.Fatalf("preview: %d %s %s", rc, raw, errs)
		}
		if p.Schema != 1 || p.Name != recipe.Name || p.Backend != "builder" || p.Available || p.Release != "trixie" ||
			p.Snapshot == "" || p.Epoch <= 0 || slices.Contains(p.Packages, "ripgrep") != (recipe.Name == "workbench") ||
			!slices.Contains(p.Packages, "curl") || p.Compression != "none" || p.Kernel.Kind != "custom" ||
			p.Signing.KeyPresent || p.Signing.TrustedForName || p.Signing.EnrollHint == "" ||
			p.Workload.UID != 1000 || p.Workload.GID != 1000 || len(p.Workload.Argv) == 0 ||
			p.Policy.Action != "template" || p.Policy.Policy == nil ||
			!slices.Contains(p.Warnings, "Using uncompressed EROFS because the selected kernel has no verified zstd support") {
			t.Fatalf("wrong plan: %s", raw)
		}
	}
	// -y gives a recipe the policy that Scuro has for it, and flags change that one.
	rc, raw, errs := call("workbench", "-dry-run", "-json", "-y", "-kernel", kernel, "-memory", "4096")
	var written struct {
		Policy previewPolicy `json:"policy_preview"`
	}
	if rc != 0 || errs != "" || json.Unmarshal([]byte(raw), &written) != nil || written.Policy.Action != "write" ||
		!written.Policy.Policy.Network.HostExec || written.Policy.Policy.Resources.ScratchMiB != 4096 || written.Policy.Policy.Resources.MemoryMiB != 4096 {
		t.Errorf("the policy of a recipe with -y: %d %s %s", rc, raw, errs)
	}
	rc, raw, errs = call("workbench", "-dry-run", "-json")
	var portablePlan struct {
		Backend       string         `json:"backend"`
		Available     bool           `json:"backend_available"`
		BuilderSource string         `json:"builder_source"`
		BuilderPolicy *policy.Policy `json:"builder_policy"`
	}
	if rc != 0 || errs != "" || json.Unmarshal([]byte(raw), &portablePlan) != nil ||
		portablePlan.Backend != "builder" || !portablePlan.Available ||
		!strings.HasPrefix(portablePlan.BuilderSource, "https://snapshot.debian.org/archive/debian/") ||
		portablePlan.BuilderPolicy == nil {
		t.Fatalf("portable package preview: %d %s %s", rc, raw, errs)
	}

	rc, raw, errs = call("-name", "custom", "-dry-run", "-json", "-kernel", kernel, "-no-policy")
	if rc != 0 || !strings.Contains(raw, `"action": "none"`) || !strings.Contains(raw, `"uid": 1000`) {
		t.Fatalf("preview with the packaged default workload: %d %s %s", rc, raw, errs)
	}

	policies := t.TempDir()
	policyText, err := os.ReadFile(filepath.Join(packageDir, "images/base/policy.json"))
	if err != nil {
		t.Fatal(err)
	}
	reuse := filepath.Join(policies, "base.json")
	if err := os.WriteFile(reuse, policyText, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SCURO_POLICY_PATH", policies)
	rc, raw, errs = call("base", "-dry-run", "-json", "-kernel", kernel)
	if rc != 0 || !strings.Contains(raw, `"action": "reuse"`) || !strings.Contains(raw, reuse) || !json.Valid([]byte(raw)) {
		t.Fatalf("preview with an existing policy: %d %s %s", rc, raw, errs)
	}
	for _, args := range [][]string{
		{"-list", "-json", "base"}, {"-list", "-save"}, {"base", "-json"},
		{"base", "-json", "-dry-run", "-i"}, {"base", "-json", "-dry-run", "-save"},
		{"base", "-json", "-dry-run", "-download-only"},
	} {
		if rc, raw, errs := call(args...); rc != 1 || raw != "" || errs == "" {
			t.Errorf("allowed %q: %d %s %s", args, rc, raw, errs)
		}
	}
	entries, err := os.ReadDir(os.Getenv("XDG_CONFIG_HOME"))
	if err != nil || len(entries) != 0 {
		t.Fatalf("preview wrote user config: %v, %v", entries, err)
	}
}
