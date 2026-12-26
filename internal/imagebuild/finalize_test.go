package imagebuild

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// runFinalize runs images/mkosi/mkosi.finalize on a fake build root that has
// the nvidia-smi package installed with the given dpkg file list and files.
func runFinalize(t *testing.T, listed string, files map[string]string, workload string) (string, error, string) {
	t.Helper()
	root := t.TempDir()
	put := func(name, body string) {
		p := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	put("var/lib/dpkg/info/nvidia-smi.list", listed)
	put("etc/scuro/workload.json", workload)
	put("usr/bin/placeholder", "")
	for n, b := range files {
		put(n, b)
	}
	// Read the script first: Go's test cache checks only the files the test
	// reads, not those the shell reads.
	const finalize = "../../images/mkosi/mkosi.finalize"
	if _, err := os.ReadFile(finalize); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("sh", finalize)
	cmd.Env = append(os.Environ(), "BUILDROOT="+root)
	out, err := cmd.CombinedOutput()
	return root, err, string(out)
}

func TestFinalizeFindsNvidiaSmiWhereverThePackagePutIt(t *testing.T) {
	for name, tc := range map[string]struct {
		listed string
		files  map[string]string
		want   string
	}{
		"debian layout":  {"/usr/lib/nvidia/current/nvidia-smi\n", map[string]string{"usr/lib/nvidia/current/nvidia-smi": "x"}, "/usr/lib/nvidia/current/nvidia-smi"},
		"other location": {"/opt/nvidia/bin/nvidia-smi\n", map[string]string{"opt/nvidia/bin/nvidia-smi": "x"}, "/opt/nvidia/bin/nvidia-smi"},
	} {
		t.Run(name, func(t *testing.T) {
			root, err, out := runFinalize(t, tc.listed, tc.files, `{"argv":["/usr/bin/nvidia-smi"]}`)
			if err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			got, err := os.Readlink(filepath.Join(root, "usr/bin/nvidia-smi"))
			if err != nil || got != tc.want {
				t.Fatalf("usr/bin/nvidia-smi -> %q, %v; want %q", got, err, tc.want)
			}
		})
	}
}

func TestFinalizeWarnsAboutMissingNvidiaSmi(t *testing.T) {
	const listed = "/usr/share/doc/nvidia-smi/copyright\n"
	_, err, out := runFinalize(t, listed, nil, `{"argv":["/usr/bin/nvidia-smi"]}`)
	if err != nil {
		t.Fatalf("finalizer acted on a workload before its final files were installed: %v\n%s", err, out)
	}
	if !strings.Contains(out, "warning: nvidia-smi is installed") || !strings.Contains(out, strings.TrimSpace(listed)) {
		t.Fatalf("expected a warning with the package listing, got:\n%s", out)
	}
}

func TestFinalizeKeepsAnExistingNvidiaSmi(t *testing.T) {
	root, err, out := runFinalize(t, "/usr/bin/nvidia-smi\n", map[string]string{"usr/bin/nvidia-smi": "real"}, `{"argv":["/usr/bin/nvidia-smi"]}`)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if fi, err := os.Lstat(filepath.Join(root, "usr/bin/nvidia-smi")); err != nil || fi.Mode()&os.ModeSymlink != 0 {
		t.Fatalf("an existing program was replaced: %v", err)
	}
}
