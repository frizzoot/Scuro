package packaging

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The signature covers exactly the files that were tested, for one architecture
// or for both together.
func TestSignQualified(t *testing.T) {
	python, err := exec.Command("python3", "-c", "import hashlib; hashlib.file_digest").CombinedOutput()
	if err != nil {
		t.Skipf("no Python 3.11: %s", python)
	}
	x86 := map[string]string{
		"scuro-cpu-x86_64.tar.gz": "x archive", "scuro-kernel-cpu-6.18.9.config": "x config",
		"scuro_1.0_amd64.deb": "x deb", "scuro-1.0-1.x86_64.rpm": "x rpm", "scuro-1.0-1-x86_64.pkg.tar.zst": "x arch",
		"linux-6.18.9-scuro-cpu-source.tar.xz": "source", "scuro-release-materials.tar.gz": "materials",
	}
	arm := map[string]string{
		"scuro-cpu-arm64.tar.gz": "a archive", "scuro-kernel-cpu-6.18.9-arm64.config": "a config", "scuro_1.0_arm64.deb": "a deb",
	}
	sum := func(s string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(s))) }
	type result map[string]any
	x86Result := func() result {
		return result{"architecture": "amd64", "result": "pass", "official_release": true, "first_run": true, "resumed_from": nil,
			"kernel": "6.18.9-scuro-cpu", "archive_sha256": sum("x archive"), "kernel_config_sha256": sum("x config")}
	}
	armResult := func() result {
		r := x86Result()
		r["architecture"], r["archive_sha256"], r["kernel_config_sha256"] = "arm64", sum("a archive"), sum("a config")
		r["packages"] = map[string]string{"scuro_1.0_arm64.deb": sum("a deb")}
		return r
	}
	with := func(r result, key string, value any) result { r[key] = value; return r }
	both := maps.Clone(x86)
	maps.Copy(both, arm)
	files := func(from map[string]string, name, text string) map[string]string {
		out := maps.Clone(from)
		if out[name] = text; text == "" {
			delete(out, name)
		}
		return out
	}
	// Stands in for scuro release sign: this test is about what gets signed.
	signer := filepath.Join(t.TempDir(), "scuro")
	if err := os.WriteFile(signer, []byte("#!/bin/sh\necho signature\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name    string
		files   map[string]string
		results []result
		want    string // the error, or "" when it signs
	}{
		{"x86-64 alone", x86, []result{x86Result()}, ""},
		{"both", both, []result{x86Result(), armResult()}, ""},
		{"both, the other way round", both, []result{armResult(), x86Result()}, ""},
		{"ARM files without a result", both, []result{x86Result()}, "Unexpected entries"},
		{"swapped results", both, []result{with(x86Result(), "architecture", "arm64"), with(armResult(), "architecture", "amd64")}, "Expected"},
		{"swapped archives", both, []result{with(x86Result(), "archive_sha256", sum("a archive")), with(armResult(), "archive_sha256", sum("x archive"))}, "The standalone archive differs"},
		{"the same result twice", both, []result{x86Result(), x86Result()}, "one result for each architecture"},
		{"ARM alone", arm, []result{armResult()}, "Expected a result for amd64"},
		{"no architecture", x86, []result{with(x86Result(), "architecture", nil)}, "one result for each architecture"},
		{"a failed ARM test", both, []result{x86Result(), with(armResult(), "result", "fail")}, "first-run result for arm64"},
		{"no tested ARM package", both, []result{x86Result(), with(armResult(), "packages", nil)}, "Expected the tested packages"},
		{"an ARM package nobody tested", files(both, "scuro-1.0-1.aarch64.rpm", "a rpm"), []result{x86Result(), armResult()}, "The package differs from the qualified candidate: scuro-1.0-1.aarch64.rpm"},
		{"another ARM package", files(both, "scuro_1.0_arm64.deb", "new"), []result{x86Result(), armResult()}, "The package differs"},
		{"a tested package is missing", files(both, "scuro_1.0_arm64.deb", ""), []result{x86Result(), armResult()}, "not in the release directory"},
		{"no rpm for x86-64", files(x86, "scuro-1.0-1.x86_64.rpm", ""), []result{x86Result()}, "Expected exactly one asset"},
		{"another kernel config", files(both, "scuro-kernel-cpu-6.18.9-arm64.config", "new"), []result{x86Result(), armResult()}, "The kernel config differs"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir, records := t.TempDir(), t.TempDir()
			for name, text := range tt.files {
				if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			args := []string{signRelease, "sign-qualified", dir, signer}
			for i, r := range tt.results {
				b, err := json.Marshal(r)
				if err != nil {
					t.Fatal(err)
				}
				file := filepath.Join(records, fmt.Sprint(i))
				if err := os.WriteFile(file, b, 0o644); err != nil {
					t.Fatal(err)
				}
				args = append(args, file)
			}
			cmd := exec.Command("sh", args...)
			cmd.Env = append(os.Environ(), "SCURO_RELEASE_SCURO="+signer)
			out, err := cmd.CombinedOutput()
			sums, _ := os.ReadFile(filepath.Join(dir, "SHA256SUMS"))
			if tt.want != "" {
				if err == nil || !strings.Contains(string(out), tt.want) || len(sums) != 0 {
					t.Errorf("got %v: %s\nwant %q and no list", err, out, tt.want)
				}
				return
			}
			var listed []string
			for l := range strings.Lines(string(sums)) {
				listed = append(listed, strings.Fields(l)[1])
			}
			if want := slices.Sorted(maps.Keys(tt.files)); err != nil || !slices.Equal(listed, want) {
				t.Errorf("%v: %s\nlisted %v\nwant %v", err, out, listed, want)
			}
		})
	}
}

// The package definition has no fixed architecture: the builder fills in every one.
func TestPackageArchitectures(t *testing.T) {
	def, err := os.ReadFile("nfpm/nfpm.yaml")
	if err != nil {
		t.Fatal(err)
	}
	builder, err := os.ReadFile("../tools/release/build-packages.sh")
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{"SCURO_ARCH", "SCURO_QEMU_DEB", "SCURO_QEMU_RPM", "SCURO_QEMU_ARCH"} {
		if strings.Count(string(def), "${"+v+"}") != 1 || !strings.Contains(string(builder), `s|\${`+v+`}|`) {
			t.Errorf("%s is not in the package definition once and filled in by the builder", v)
		}
	}
	if strings.Contains(string(def), "qemu-system") {
		t.Error("the package definition names the QEMU package of one architecture")
	}
}
