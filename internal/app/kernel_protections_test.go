package app

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"scuro/internal/kernelstore"
)

// A kernel whose build folder is gone is still out of date when its config, which is
// in the signed release, lacks a protection.
func TestKernelNewsProtections(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("SCURO_KERNEL_DIR", "")
	script, err := filepath.Abs("../../images/kernel/build-kernel.sh")
	if err != nil {
		t.Fatal(err)
	}
	check, err := os.ReadFile("../../images/kernel/check-config.sh")
	if err != nil {
		t.Fatal(err)
	}
	for arch, name := range map[string]string{"amd64": "x86", "arm64": "arm64"} { // as a manifest and the script name it
		_, list, _ := strings.Cut(string(check), "protections_"+name+"='")
		list, _, _ = strings.Cut(list, "'")
		if len(strings.Fields(list)) < 10 {
			t.Fatalf("%s: the script lists %q", arch, list)
		}
		full := "CONFIG_" + strings.Join(strings.Fields(list), "=y\nCONFIG_") + "=y\n"
		for _, c := range []struct {
			name, config string
			newer        bool
		}{
			{"all", full, false},
			{"one is off", strings.Replace(full, "CONFIG_CPU_MITIGATIONS=y\n", "# CONFIG_CPU_MITIGATIONS is not set\n", 1), true},
			{"no config", "", false},
		} {
			k := &kernelstore.Info{Path: filepath.Join(t.TempDir(), "vmlinuz")}
			k.Kind, k.Version, k.Architecture = "cpu", "6.18.64-scuro-cpu", arch
			if c.config != "" {
				if err := os.WriteFile(filepath.Join(filepath.Dir(k.Path), "config"), []byte(c.config), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			n := kernelNews(script, "cpu", k, true)
			if (n.Newer != "") != c.newer || (n.Unchecked == "") != c.newer {
				t.Errorf("%s, %s: got %+v", arch, c.name, n)
			}
		}
	}
}
