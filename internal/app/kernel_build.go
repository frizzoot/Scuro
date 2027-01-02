package app

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"scuro/internal/kernelstore"
)

// DefaultNvidiaDriver is the NVIDIA driver version scuro gpu setup builds
// unless -driver names another. NVIDIA's Debian 13 archive must have its user
// space, and its open kernel modules must build against the GPU kernel.
const DefaultNvidiaDriver = "595.112.07"

// KernelWorkDir is where kernel sources, builds and bundles are kept.
func KernelWorkDir() string {
	if d := os.Getenv("SCURO_KERNEL_DIR"); d != "" {
		return d
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, "scuro-kernel")
}

// KernelBuildScript selects the build files shipped with the running CLI.
func KernelBuildScript() string {
	root, installed, err := ExecutableToolRoot()
	if err != nil {
		return ""
	}
	dir := "images/kernel"
	if installed {
		dir = "kernel"
	}
	files := []string{"build-kernel.sh", "check-config.sh", "common.config", "x86.config", "arm64.config", "linux-7.config", "cpu.config", "gpu.config", "cmdline.txt"}
	for i := range files {
		files[i] = filepath.Join(dir, files[i])
	}
	files = append(files, "packaging/ui.sh") // the script's output helpers
	if CheckToolFiles(root, installed, files...) != nil {
		return ""
	}
	return filepath.Join(root, dir, "build-kernel.sh")
}

// RetainedKernelBuild finds the build directory that the selected kernel came
// from. It uses both the kernel and module certificate recorded in the trusted
// selection. A newer build on disk may never have been selected.
func RetainedKernelBuild(work string, selected *kernelstore.Info) (string, error) {
	entries, err := os.ReadDir(filepath.Join(work, "out"))
	if err != nil {
		return "", err
	}
	for _, e := range entries {
		if !e.IsDir() || !strings.HasPrefix(e.Name(), selected.Kind+"-") {
			continue
		}
		generation := filepath.Join(work, "out", e.Name())
		build := filepath.Join(generation, "build")
		if !fileMatches(kernelstore.BootImage(build), selected.KernelSHA256) {
			continue
		}
		if selected.ModuleCertSHA256 == "" { // the CPU kernel has no modules
			return build, nil
		}
		if fileMatches(filepath.Join(build, "certs", "signing_key.x509"), selected.ModuleCertSHA256) {
			for _, path := range []string{"Module.symvers", "certs/signing_key.pem", "scripts/sign-file"} {
				if _, err := os.Stat(filepath.Join(build, path)); err != nil {
					return "", fmt.Errorf("the build directory of the GPU kernel is not complete: %w", err)
				}
			}
			if st, err := os.Stat(filepath.Join(generation, "source")); err != nil || !st.IsDir() {
				return "", errors.New("the build directory of the GPU kernel has no source directory")
			}
			return build, nil
		}
	}
	return "", errors.New("no build directory matches the selected " + strings.ToUpper(selected.Kind) + " kernel")
}

// KernelIsCurrent asks the kernel build script whether a new build of kind
// would have the same Linux version and options as the finished one in build.
// With offline it does not ask kernel.org for a newer version, so only the
// series and the options count.
func KernelIsCurrent(script, kind, build string, offline bool) (current bool, reason string, err error) {
	if script == "" {
		return false, "", errors.New("the kernel build script is not installed")
	}
	args := []string{kind, "--current", build}
	if offline {
		args = append(args, "--offline")
	}
	reason, code, err := askKernelScript(script, args...)
	if code == 3 {
		return false, reason, nil
	}
	return err == nil, reason, err
}

// NewestKernel asks the kernel build script for the newest Linux version that a
// build without a version takes.
func NewestKernel(script, kind string) (string, error) {
	version, _, err := askKernelScript(script, kind, "--newest")
	if err != nil {
		return "", err
	}
	return version, nil
}

// kernelUnprotected says that the selected kernel was built without a protection
// against processor flaws that each Scuro kernel must have now. A config that it
// cannot read or check says nothing.
func kernelUnprotected(script, kind string, k *kernelstore.Info) bool {
	arch := k.Architecture
	if arch == "amd64" {
		arch = "x86" // as the script names it
	}
	cmd := exec.Command("/bin/sh", filepath.Join(filepath.Dir(script), "check-config.sh"),
		"--protections", filepath.Join(filepath.Dir(k.Path), "config"), kind, arch)
	out, err := cmd.Output()
	return err != nil && bytes.Contains(out, []byte("UNSAFE "))
}

// askKernelScript runs the kernel build script for an answer on its output. An
// error is the last line that the script wrote about it.
func askKernelScript(script string, args ...string) (answer string, code int, err error) {
	var out, log bytes.Buffer
	cmd := exec.Command("/bin/sh", append([]string{script}, args...)...)
	cmd.Stdout, cmd.Stderr = &out, &log
	err = cmd.Run()
	answer = strings.TrimSpace(out.String())
	if err == nil {
		return answer, 0, nil
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		code = exit.ExitCode()
	}
	if msg := strings.TrimSpace(log.String()); msg != "" {
		err = errors.New(strings.TrimPrefix(msg[strings.LastIndex(msg, "\n")+1:], "Error: "))
	}
	if code != 3 {
		answer = ""
	}
	return answer, code, err
}

func fileMatches(path, expected string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	h := sha256.New()
	_, err = io.Copy(h, f)
	return err == nil && fmt.Sprintf("%x", h.Sum(nil)) == expected
}
