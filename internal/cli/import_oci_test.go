package cli

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"scuro/internal/app"
	"scuro/internal/arch"
	"scuro/internal/policy"
)

// Use real archives and real staging/policy files; only external build/sign/
// install commands are replaced at the last boundary. No guest code executes.
func ociFixture(t *testing.T, executable bool, wd string) (args []string, polPath string) {
	t.Helper()
	root := t.TempDir()
	t.Setenv("HOME", t.TempDir())
	t.Setenv("SCURO_POLICY_PATH", "")
	write := func(p string, data []byte) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(root, "images/mkosi/mkosi.conf"), nil)
	kernel := filepath.Join(root, "kernel")
	write(kernel, []byte("kernel"))
	pack := func(files map[string][]byte, mode int64) []byte {
		var b bytes.Buffer
		tw := tar.NewWriter(&b)
		for name, data := range files {
			if err := tw.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: mode, Size: int64(len(data))}); err != nil {
				t.Fatal(err)
			}
			if _, err := tw.Write(data); err != nil {
				t.Fatal(err)
			}
		}
		if err := tw.Close(); err != nil {
			t.Fatal(err)
		}
		return b.Bytes()
	}
	mode := int64(0o755)
	if !executable {
		mode = 0o644
	}
	layer := pack(map[string][]byte{"prog": []byte("program"), "state/seed": []byte("seed")}, mode)
	digest := sha256.Sum256(layer)
	cfg, _ := json.Marshal(map[string]any{"architecture": "amd64", "os": "linux", "config": map[string]any{"Cmd": []string{"/prog"}, "WorkingDir": wd}, "rootfs": map[string]any{"type": "layers", "diff_ids": []string{"sha256:" + hex.EncodeToString(digest[:])}}})
	manifest := []byte(`[{"Config":"cfg.json","RepoTags":["import-demo:latest"],"Layers":["layer.tar"]}]`)
	archive := filepath.Join(root, "image.tar")
	write(archive, pack(map[string][]byte{"cfg.json": cfg, "manifest.json": manifest, "layer.tar": layer}, 0o644))
	return []string{archive, "-root", root, "-kernel", kernel, "-name", "import-demo", "-y"}, filepath.Join(policyWriteDir(), "import-demo.json")
}

func runOCIForTest(t *testing.T, args []string, build func(ociBuild) error) (string, error) {
	t.Helper()
	var out, errs bytes.Buffer
	err := runImportOCIWith(args, strings.NewReader(""), &out, &errs, ociImportOps{lookPath: func(s string) (string, error) { return s, nil }, build: build})
	return out.String() + errs.String(), err
}

func assertNoPolicyTemps(t *testing.T, path string) {
	t.Helper()
	names, err := filepath.Glob(filepath.Join(filepath.Dir(path), ".import-oci-policy-*"))
	if err != nil || len(names) != 0 {
		t.Fatalf("temporary policies leaked: %v %v", names, err)
	}
}

func TestOCIImportPreflight(t *testing.T) {
	for name, flags := range map[string][]string{
		"underscore": {"-name", "my_image"}, "dot": {"-name", "my.image"}, "digit": {"-name", "123"}, "long": {"-name", strings.Repeat("a", 64)},
		"cpus": {"-vcpus", "0"}, "memory": {"-memory", "0"}, "scratch": {"-scratch", "-1"},
		"no policy still validates": {"-no-policy", "-vcpus", "0"}, "build only still validates": {"-no-install", "-memory", "0"},
		"replacement without policy": {"-replace-policy", "-no-policy"}, "replacement without install": {"-replace-policy", "-no-install"},
	} {
		t.Run(name, func(t *testing.T) {
			args, p := ociFixture(t, true, "")
			called := false
			_, err := runOCIForTest(t, append(args, flags...), func(ociBuild) error { called = true; return nil })
			if err == nil || called {
				t.Fatalf("preflight err=%v build=%v", err, called)
			}
			if _, err := os.Stat(p); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("policy created: %v", err)
			}
			if _, err := os.Stat(filepath.Join(filepath.Dir(args[0]), "build")); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("staging created before settings rejected: %v", err)
			}
			assertNoPolicyTemps(t, p)
		})
	}
	for name, tc := range map[string]struct {
		exec bool
		wd   string
	}{"non executable": {false, ""}, "missing workdir": {true, "/missing"}} {
		t.Run(name, func(t *testing.T) {
			args, p := ociFixture(t, tc.exec, tc.wd)
			called := false
			_, err := runOCIForTest(t, args, func(ociBuild) error { called = true; return nil })
			if err == nil || called {
				t.Fatalf("startup error=%v build=%v", err, called)
			}
			assertNoPolicyTemps(t, p)
		})
	}
}

func TestOCIImportCompletionAndPolicies(t *testing.T) {
	for name, tc := range map[string]struct {
		flags                    []string
		existing, write, install bool
		want                     string
	}{
		"new":                  {nil, false, true, true, "wrote the policy"},
		"preserve":             {nil, true, false, true, "kept the existing policy"},
		"replace":              {[]string{"-replace-policy"}, true, true, true, "wrote the policy"},
		"build only":           {[]string{"-no-install"}, false, false, false, "The image is not installed. No policy was written"},
		"build only preserves": {[]string{"-no-install"}, true, false, false, "The image is not installed. No policy was written"},
		"without policy":       {[]string{"-no-policy"}, false, false, true, "No policy was written. Create a policy"},
	} {
		t.Run(name, func(t *testing.T) {
			args, p := ociFixture(t, true, "")
			old := []byte("custom policy, including user edits\n")
			if tc.existing {
				os.MkdirAll(filepath.Dir(p), 0o755)
				if err := os.WriteFile(p, old, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			calls := 0
			out, err := runOCIForTest(t, append(args, tc.flags...), func(req ociBuild) error {
				calls++
				if req.Install != tc.install {
					t.Errorf("install=%v", req.Install)
				}
				if req.Workload.Argv[0] != "/prog" {
					t.Errorf("workload=%+v", req.Workload)
				}
				if !tc.existing {
					if _, err := os.Stat(p); !errors.Is(err, os.ErrNotExist) {
						t.Errorf("policy published before installation: %v", err)
					}
				}
				return nil
			})
			if err != nil || calls != 1 {
				t.Fatalf("calls=%d err=%v output=%s", calls, err, out)
			}
			if !containsOCI(out, tc.want) || containsOCI(out, "scuro run") {
				t.Fatalf("misleading completion: %s", out)
			}
			got, readErr := os.ReadFile(p)
			switch {
			case tc.write:
				pol, err := policy.Parse(got)
				if err != nil || pol.Name != "import-demo" || len(pol.Network.Egress) != 0 {
					t.Fatalf("policy=%+v err=%v", pol, err)
				}
			case tc.existing:
				if readErr != nil || !bytes.Equal(got, old) {
					t.Fatalf("custom policy changed: %q %v", got, readErr)
				}
				fi, _ := os.Stat(p)
				if fi.Mode().Perm() != 0o600 {
					t.Fatal("existing policy permissions changed")
				}
				if containsOCI(out, "the new policy has no network access") {
					t.Fatal("claimed existing policy denies network")
				}
			default:
				if !errors.Is(readErr, os.ErrNotExist) {
					t.Fatalf("unexpected policy: %q %v", got, readErr)
				}
			}
			assertNoPolicyTemps(t, p)
		})
	}
}

func TestOCIImportPolicyConcurrentCreation(t *testing.T) {
	args, p := ociFixture(t, true, "")
	out, err := runOCIForTest(t, args, func(ociBuild) error { return os.WriteFile(p, []byte("concurrent edit"), 0o600) })
	got, _ := os.ReadFile(p)
	if err != nil || string(got) != "concurrent edit" || !containsOCI(out, "kept the existing policy") {
		t.Fatalf("%q %v %s", got, err, out)
	}
	assertNoPolicyTemps(t, p)
}

func TestOCIImportFailureAndCancellation(t *testing.T) {
	for _, cancel := range []bool{false, true} {
		t.Run(map[bool]string{false: "failed build", true: "cancelled"}[cancel], func(t *testing.T) {
			args, p := ociFixture(t, true, "")
			if cancel {
				args = args[:len(args)-1]
			}
			calls := 0
			out, err := runOCIForTest(t, args, func(ociBuild) error { calls++; return errors.New("assembly failed") })
			if cancel {
				if err != nil || calls != 0 {
					t.Fatalf("cancel: %v calls=%d", err, calls)
				}
			} else if err == nil || calls != 1 {
				t.Fatalf("failure: %v calls=%d", err, calls)
			}
			if _, err := os.Stat(p); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("published on failure: %v", err)
			}
			if containsOCI(out, "installed image") || containsOCI(out, "wrote policy") {
				t.Fatalf("false completion: %s", out)
			}
			assertNoPolicyTemps(t, p)
		})
	}
}

func TestOCIImportPreservesEffectivePolicy(t *testing.T) {
	args, p := ociFixture(t, true, "")
	dir := t.TempDir()
	t.Setenv("SCURO_POLICY_PATH", dir)
	effective := filepath.Join(dir, "import-demo.json")
	os.WriteFile(effective, []byte("effective policy"), 0o600)
	out, err := runOCIForTest(t, args, func(ociBuild) error { return nil })
	if err != nil || !containsOCI(out, "kept the existing policy "+effective) {
		t.Fatalf("%v %s", err, out)
	}
	if _, err := os.Stat(p); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("created a shadowing policy: %v", err)
	}
}

func TestOCIImportPolicyPublishFailureReportsInstalledImage(t *testing.T) {
	args, p := ociFixture(t, true, "")
	_, err := runOCIForTest(t, args, func(ociBuild) error { return os.Mkdir(p, 0o755) })
	if err == nil || !containsOCI(err.Error(), "is installed, but policy") {
		t.Fatalf("partial success not explained: %v", err)
	}
	assertNoPolicyTemps(t, p)
}

func containsOCI(s, sub string) bool {
	return strings.Contains(strings.ToLower(s), strings.ToLower(sub))
}

func TestOCIImportRejectsUnsafePolicyDestinationBeforeBuild(t *testing.T) {
	for _, link := range []bool{false, true} {
		t.Run(map[bool]string{false: "directory", true: "symlink"}[link], func(t *testing.T) {
			args, p := ociFixture(t, true, "")
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				t.Fatal(err)
			}
			var err error
			if link {
				target := filepath.Join(t.TempDir(), "target")
				os.WriteFile(target, []byte("keep"), 0o600)
				err = os.Symlink(target, p)
			} else {
				err = os.Mkdir(p, 0o755)
			}
			if err != nil {
				t.Fatal(err)
			}
			called := false
			_, err = runOCIForTest(t, args, func(ociBuild) error { called = true; return nil })
			if err == nil || called {
				t.Fatalf("policy destination accepted: %v build=%v", err, called)
			}
		})
	}
}

func TestOCIImportWarnsAboutConcurrentPolicyPrecedenceChange(t *testing.T) {
	args, p := ociFixture(t, true, "")
	dir := t.TempDir()
	t.Setenv("SCURO_POLICY_PATH", dir)
	effective := filepath.Join(dir, "import-demo.json")
	out, err := runOCIForTest(t, args, func(ociBuild) error { return os.WriteFile(effective, []byte("policy created during build"), 0o600) })
	if err != nil || !containsOCI(out, effective+" comes first") || containsOCI(out, "scuro run") {
		t.Fatalf("precedence change: %v %s", err, out)
	}
	assertNoPolicyTemps(t, p)
}

func TestOCIWritableMappingReachesSignedWorkload(t *testing.T) {
	args, p := ociFixture(t, true, "")
	out, err := runOCIForTest(t, append(args, "-writable", "/state"), func(req ociBuild) error {
		if len(req.Workload.WritablePaths) != 1 || req.Workload.WritablePaths[0] != "/state" {
			t.Fatalf("mapping missing: %+v", req.Workload)
		}
		if _, ok := req.Metadata["state/seed"]; !ok {
			t.Fatal("guest ownership metadata missing")
		}
		return nil
	})
	if err != nil || !containsOCI(out, "copied to the scratch disk") {
		t.Fatalf("%v %s", err, out)
	}
	assertNoPolicyTemps(t, p)
}

func TestOCIWritableMappingPreflight(t *testing.T) {
	for _, flags := range [][]string{{"-writable", "/state", "-scratch", "0"}, {"-writable", "/run"}, {"-writable", "/missing"}, {"-writable", "/state", "-writable", "/state"}} {
		args, _ := ociFixture(t, true, "")
		called := false
		_, err := runOCIForTest(t, append(args, flags...), func(ociBuild) error { called = true; return nil })
		if err == nil || called {
			t.Fatalf("accepted %v: err=%v built=%v", flags, err, called)
		}
	}
	args, p := ociFixture(t, true, "")
	pol, err := app.PresetPolicy("import-demo", "none", nil, nil, 2, 1024, 0)
	if err != nil {
		t.Fatal(err)
	}
	data, err := app.MarshalPolicy(pol)
	if err != nil {
		t.Fatal(err)
	}
	os.MkdirAll(filepath.Dir(p), 0o755)
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = runOCIForTest(t, append(args, "-writable", "/state"), func(ociBuild) error { t.Fatal("built without policy scratch"); return nil })
	if err == nil || !containsOCI(err.Error(), "existing policy") {
		t.Fatalf("ignored preserved policy scratch setting: %v", err)
	}
}

// A package ships no images/mkosi. Outside a source or release directory the
// import builds in the user's state directory with the installed guest agent.
func TestOCIImportWithoutSourceTreeUsesInstalledAgent(t *testing.T) {
	args, _ := ociFixture(t, true, "")
	var rest []string
	for i := 0; i < len(args); i++ {
		if args[i] == "-root" {
			i++
			continue
		}
		rest = append(rest, args[i])
	}
	state := t.TempDir()
	t.Setenv("XDG_STATE_HOME", state)
	t.Chdir(t.TempDir())
	var got ociBuild
	var checkedImage string
	ops := ociImportOps{
		lookPath:        func(s string) (string, error) { return s, nil },
		installedAgent:  func() (string, error) { return "/usr/libexec/scuro/scuro-agent", nil },
		installedHelper: func() (string, error) { return "/usr/libexec/scuro/scuro-helper", nil },
		checkSigner: func(path, image string) error {
			checkedImage = image
			return nil
		},
		build: func(req ociBuild) error { got = req; return nil },
	}
	var out, errs bytes.Buffer
	if err := runImportOCIWith(rest, strings.NewReader(""), &out, &errs, ops); err != nil {
		t.Fatalf("%v\n%s%s", err, out.String(), errs.String())
	}
	if checkedImage != "import-demo" {
		t.Fatalf("signer checked for %q, want import-demo", checkedImage)
	}
	if got.Agent != "/usr/libexec/scuro/scuro-agent" || got.Helper != "/usr/libexec/scuro/scuro-helper" || got.Root != filepath.Join(state, "scuro") {
		t.Fatalf("workspace: agent %q helper %q root %q", got.Agent, got.Helper, got.Root)
	}
	if st, err := os.Stat(filepath.Join(state, "scuro", "build")); err != nil || st.Mode().Perm() != 0o700 {
		t.Fatalf("build directory: %v %v", st, err)
	}

	ready := ops.checkSigner
	untrusted := errors.New("signer is not trusted for import-demo")
	ops.checkSigner = func(string, string) error { return untrusted }
	got = ociBuild{}
	if err := runImportOCIWith(rest, strings.NewReader(""), &out, &errs, ops); !errors.Is(err, untrusted) || got.Agent != "" {
		t.Fatalf("an untrusted signer must stop the import before build: %v, agent %q", err, got.Agent)
	}
	ops.checkSigner = ready

	ops.installedHelper = func() (string, error) { return "", errors.New("helper not owned by root") }
	out.Reset()
	errs.Reset()
	if err := runImportOCIWith(rest, strings.NewReader(""), &out, &errs, ops); err == nil || !strings.Contains(err.Error(), "helper not owned by root") {
		t.Fatalf("an unusable installed helper must stop the import: %v", err)
	}
	ops.installedHelper = func() (string, error) { return "/usr/libexec/scuro/scuro-helper", nil }

	ops.installedAgent = func() (string, error) { return "", errors.New("not owned by root") }
	out.Reset()
	errs.Reset()
	err := runImportOCIWith(rest, strings.NewReader(""), &out, &errs, ops)
	if err == nil || !strings.Contains(err.Error(), "not owned by root") || !strings.Contains(err.Error(), "-root DIR") {
		t.Fatalf("an unusable agent must say how to go on: %v", err)
	}
	// An explicit -root that is not a tree is never replaced by the installed programs.
	err = runImportOCIWith(append(rest, "-root", t.TempDir()), strings.NewReader(""), &out, &errs, ops)
	if err == nil || !strings.Contains(err.Error(), "not a Scuro source or release tree") {
		t.Fatalf("explicit -root: %v", err)
	}
}

// KVM cannot run the programs of another architecture.
func TestOCIImportOfAnotherArchitecture(t *testing.T) {
	args, _ := ociFixture(t, true, "/")
	t.Cleanup(arch.SetHost("arm64"))
	_, err := runOCIForTest(t, args, func(ociBuild) error { t.Error("the image was built"); return nil })
	if err == nil || err.Error() != "the image is for linux/amd64, and VMs on this host run linux/arm64. Save the image for that platform" {
		t.Errorf("%v", err)
	}
}
