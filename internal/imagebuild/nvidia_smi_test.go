package imagebuild

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBuildChecksNvidiaSMIAfterInstallingSelectedWorkload(t *testing.T) {
	for _, tc := range []struct {
		name, program string
		addProgram    bool
		wantError     bool
	}{
		{name: "nvidia-smi missing", program: "/usr/bin/nvidia-smi", wantError: true},
		{name: "nvidia-smi supplied by an overlay", program: "/usr/bin/nvidia-smi", addProgram: true},
		{name: "CUDA probe with no nvidia-smi", program: "/usr/lib/scuro/cuda-check"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root, kernel := newTree(t)
			workload := filepath.Join(root, "selected-workload.json")
			if err := os.WriteFile(workload, []byte(`{"argv":["`+tc.program+`"],"uid":1000,"gid":1000}`), 0o644); err != nil {
				t.Fatal(err)
			}
			tree := filepath.Join(root, MkosiDir, "mkosi.output", "rootfs")
			fr := &fakeRunner{t: t, root: root}
			fake := runnerFunc(func(c Cmd) error {
				if err := fr.Run(c); err != nil {
					return err
				}
				if len(c.Argv) > 1 && c.Argv[1] == "add-files" && tc.addProgram {
					for _, dir := range []string{"usr/bin", "opt/nvidia"} {
						if err := os.MkdirAll(filepath.Join(tree, dir), 0o755); err != nil {
							return err
						}
					}
					if err := os.WriteFile(filepath.Join(tree, "opt/nvidia/nvidia-smi"), []byte("program"), 0o755); err != nil {
						return err
					}
					for _, rel := range []string{".", "usr", "usr/bin", "opt", "opt/nvidia", "opt/nvidia/nvidia-smi"} {
						if err := os.Chmod(filepath.Join(tree, rel), 0755); err != nil {
							return err
						}
					}
					return os.Symlink("/opt/nvidia/nvidia-smi", filepath.Join(tree, "usr/bin/nvidia-smi"))
				}
				return nil
			})
			build := &Builder{Root: root, Run: fake, Sign: fakeSign}
			spec := &Spec{Name: "demo", Kernel: kernel, Workload: workload}
			if tc.addProgram {
				spec.Trees = []string{t.TempDir()}
			}
			err := build.Build(spec)
			if tc.wantError {
				if err == nil || !strings.Contains(err.Error(), "the workload runs /usr/bin/nvidia-smi, but the image has no executable there") {
					t.Fatalf("got %v, want missing nvidia-smi error", err)
				}
				if strings.Contains(strings.Join(fr.cmds, "\n"), "mkfs.erofs") {
					t.Fatal("assembled an image after its executable check failed")
				}
			} else if err != nil {
				t.Fatal(err)
			}
		})
	}
}
