package packaging

import (
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"scuro/internal/helperipc"
	"scuro/internal/imagebuild"
	"scuro/internal/vm"
)

// shellScripts are the files these tests run in a shell, from this directory.
// Go caches a test result and checks only the files the test itself reads,
// not those a shell reads. TestShellScriptsExist reads them, so a changed or
// moved script makes the tests run again.
var shellScripts = []string{"host-setup.sh", "nfpm/scripts/postremove.sh", signRelease, buildKernel, checkConfig, buildVolume, checkNumbers, "ui.sh", filepath.Join("..", "tools", "release", "arch.sh"), "nfpm/scripts/preinstall.sh"}

var (
	signRelease  = filepath.Join("..", "tools", "release", "sign-release.sh")
	checkNumbers = filepath.Join("..", "tools", "release", "check-numbers.sh")
	buildKernel  = filepath.Join("..", "images", "kernel", "build-kernel.sh")
	checkConfig  = filepath.Join("..", "images", "kernel", "check-config.sh")
	buildVolume  = filepath.Join("..", "images", "build-volume.sh")
)

func TestShellScriptsExist(t *testing.T) {
	for _, s := range shellScripts {
		if _, err := os.ReadFile(s); err != nil {
			t.Error(err)
		}
	}
}

// runHostSetup sources packaging/host-setup.sh in a shell where systemctl is a
// stub, and runs script. systemd says whether the host has systemd running.
func runHostSetup(t *testing.T, systemctl string, systemd bool, script string) (string, error) {
	t.Helper()
	dir := t.TempDir()
	stubs := filepath.Join(dir, "bin")
	if err := os.MkdirAll(stubs, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stubs, "systemctl"), []byte("#!/bin/sh\n"+systemctl+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	run := filepath.Join(dir, "run-systemd")
	if systemd {
		if err := os.MkdirAll(run, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.Command("sh", "-c", ". ./host-setup.sh\n"+script)
	cmd.Env = append(os.Environ(), "PATH="+stubs+":"+os.Getenv("PATH"), "SCURO_SYSTEMD_RUN_DIR="+run, "SU=false")
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// A new long-term series on kernel.org must not change what a source install
// builds before Scuro was tested with it.
func TestKernelBuildStaysInSeries(t *testing.T) {
	dir := t.TempDir()
	stubs := filepath.Join(dir, "bin")
	if err := os.MkdirAll(stubs, 0o755); err != nil {
		t.Fatal(err)
	}
	// curl lists the releases and records every other download, which fails.
	curl := `#!/bin/sh
for url; do :; done
case "$url" in
  */releases.json) cat <<'EOF'
{"releases": [
  {"moniker": "stable", "version": "6.18.99"},
  {"moniker": "longterm", "version": "7.3.11"},
  {"moniker": "longterm", "version": "6.18.9"},
  {"moniker": "longterm", "version": "6.18.71"},
  {"moniker": "longterm", "version": "6.180.1"},
  {"moniker": "longterm", "version": "6.12.117"}
]}
EOF
  ;;
  *) echo "$url" >> "$STUB_LOG"; exit 22 ;;
esac
`
	for _, tool := range []string{"xz", "gcc", "make", "flex", "bison", "bc", "zstd", "gpg"} {
		if err := os.WriteFile(filepath.Join(stubs, tool), []byte("#!/bin/sh\nexit 1\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(stubs, "curl"), []byte(curl), 0o755); err != nil {
		t.Fatal(err)
	}
	log := filepath.Join(dir, "downloads")
	cmd := exec.Command("sh", buildKernel, "cpu")
	cmd.Env = append(os.Environ(), "PATH="+stubs+":"+os.Getenv("PATH"), "SCURO_KERNEL_DIR="+filepath.Join(dir, "work"), "STUB_LOG="+log)
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("a build without a download passed:\n%s", out)
	}
	got, _ := os.ReadFile(log)
	if want := "https://cdn.kernel.org/pub/linux/kernel/v6.x/linux-6.18.71.tar.sign\n"; string(got) != want {
		t.Fatalf("downloads %q, want %q\n%s", got, want, out)
	}
}

// scuro gpu setup uses a finished kernel again only if a new build would have
// the same version and options.
func TestKernelBuildIsCurrent(t *testing.T) {
	dir := t.TempDir()
	write := func(path, text string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	releases := filepath.Join(dir, "releases.json")
	write(filepath.Join(dir, "bin", "curl"), "#!/bin/sh\nexec cat '"+releases+"'\n")
	options, err := exec.Command("sh", checkConfig, "--fragment", "6", "gpu", "x86").Output()
	if err != nil || !strings.Contains(string(options), "CONFIG_MODULE_SIG_FORCE=y\n") {
		t.Fatalf("options: %v\n%s", err, options)
	}
	lines := strings.SplitAfter(string(options), "\n")
	slices.Reverse(lines)
	build := filepath.Join(dir, "build")
	write(filepath.Join(build, "include", "config", "kernel.release"), "6.18.71-scuro-gpu\n")
	for _, c := range []struct {
		name, newest, options string
		args                  []string
		exit                  int
		says                  string
	}{
		{"same", "6.18.71", string(options), nil, 0, "unchanged"},
		{"same in another order", "6.18.71", strings.Join(lines, ""), nil, 0, "unchanged"},
		{"newer release", "6.18.72", string(options), nil, 3, "Linux 6.18.72 replaces 6.18.71"},
		{"other options", "6.18.71", string(options) + "CONFIG_MORE=y\n", nil, 3, "options changed"},
		{"another value", "6.18.71", strings.Replace(string(options), "CONFIG_MODULE_SIG_FORCE=y", "CONFIG_MODULE_SIG_FORCE=n", 1), nil, 3, "options changed"},
		{"no options", "6.18.71", "", nil, 3, "options changed"},
		{"no release in the series", "7.3.1", string(options), nil, 1, "Cannot find"},
		{"newer release, offline", "6.18.72", string(options), []string{"--offline"}, 0, "options of Linux 6.18.71 are unchanged"},
		{"other options, offline", "6.18.72", string(options) + "CONFIG_MORE=y\n", []string{"--offline"}, 3, "options changed"},
	} {
		write(releases, `{"releases": [{"moniker": "longterm", "version": "`+c.newest+`"}]}`)
		write(filepath.Join(build, "fragment.config"), c.options)
		cmd := exec.Command("sh", slices.Concat([]string{buildKernel, "gpu", "--current", build}, c.args, []string{"--arch", "x86"})...)
		cmd.Env = append(os.Environ(), "PATH="+filepath.Join(dir, "bin")+":"+os.Getenv("PATH"), "SCURO_KERNEL_DIR="+filepath.Join(dir, "work"))
		out, _ := cmd.CombinedOutput()
		if got := cmd.ProcessState.ExitCode(); got != c.exit || !strings.Contains(string(out), c.says) {
			t.Errorf("%s: exit %d, want %d\n%s", c.name, got, c.exit, out)
		}
	}
}

// addedOptions are the options that the kernels have since v0.1.0-alpha.1. Each
// change here gives every user a new kernel.
var addedOptions = []string{
	"CONFIG_CPU_MITIGATIONS=y", "CONFIG_MITIGATION_SLS=y",
	"CONFIG_EROFS_FS_ZIP=y", "CONFIG_EROFS_FS_ZIP_ZSTD=y",
	"CONFIG_RTC_CLASS=y", "CONFIG_RTC_INTF_DEV=y", "CONFIG_RTC_DRV_CMOS=y", "CONFIG_RTC_HCTOSYS=n",
}

// addedCPUOptions are only in the CPU kernel.
var addedCPUOptions = []string{"CONFIG_BINFMT_MISC=y"}

// The guest kernels for x86-64 have the options of v0.1.0-alpha.1 and the added
// ones. The order does not count.
func TestKernelOptionsMatchAlpha1(t *testing.T) {
	for _, kind := range []string{"cpu", "gpu"} {
		out, err := exec.Command("sh", checkConfig, "--fragment", "6", kind, "x86").Output()
		if err != nil {
			t.Fatal(err)
		}
		saved, err := os.ReadFile(filepath.Join("testdata", "alpha1", kind+".options"))
		if err != nil {
			t.Fatal(err)
		}
		got, want := strings.Fields(string(out)), append(strings.Fields(string(saved)), addedOptions...)
		if kind == "cpu" {
			want = append(want, addedCPUOptions...)
		}
		for _, o := range got {
			if !slices.Contains(want, o) {
				t.Errorf("%s: %s is new", kind, o)
			}
		}
		for _, o := range want {
			if !slices.Contains(got, o) {
				t.Errorf("%s: %s is missing", kind, o)
			}
		}
	}
}

// A kernel without one protection against processor flaws is refused, also when
// a new Linux has no option of that name any more.
func TestKernelProtectionsAreRequired(t *testing.T) {
	for arch, some := range map[string][]string{
		"x86":   {"CONFIG_CPU_MITIGATIONS", "CONFIG_MITIGATION_SPECTRE_V2", "CONFIG_MITIGATION_SLS"},
		"arm64": {"CONFIG_CPU_MITIGATIONS", "CONFIG_UNMAP_KERNEL_AT_EL0", "CONFIG_SHADOW_CALL_STACK"},
	} {
		check := func(options []string) (string, error) {
			t.Helper()
			file := filepath.Join(t.TempDir(), ".config")
			if err := os.WriteFile(file, []byte(strings.Join(options, "\n")+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			out, err := exec.Command("sh", checkConfig, "--protections", file, "cpu", arch).CombinedOutput()
			return string(out), err
		}
		var all []string
		for _, name := range requiredProtections(t, arch) {
			all = append(all, "CONFIG_"+name+"=y")
		}
		if out, err := check(all); err != nil || out != "" {
			t.Errorf("%s: a complete kernel: %v\n%s", arch, err, out)
		}
		for _, name := range some {
			i := slices.Index(all, name+"=y")
			if i < 0 {
				t.Errorf("%s: %s is not required", arch, name)
				continue
			}
			for what, line := range map[string]string{"off": "# " + name + " is not set", "gone": "", "a module": name + "=m"} {
				options := slices.Clone(all)
				options[i] = line
				if out, err := check(options); err == nil || !strings.Contains(out, name+" ") || strings.Count(out, "\n") != 1 {
					t.Errorf("%s: %s %s: %v\n%s", arch, name, what, err, out)
				}
			}
		}
	}
}

// TestARMKernelOptions checks what an ARM guest cannot start without, and that
// no option of the other architecture is asked for.
func TestARMKernelOptions(t *testing.T) {
	fragment := func(kind, arch string) ([]string, error) {
		out, err := exec.Command("sh", checkConfig, "--fragment", "6", kind, arch).Output()
		return strings.Fields(string(out)), err
	}
	arm, err := fragment("cpu", "arm64")
	if err != nil {
		t.Fatal(err)
	}
	x86, err := fragment("cpu", "x86")
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range []string{
		"CONFIG_SERIAL_AMBA_PL011_CONSOLE=y", "CONFIG_PCI_HOST_GENERIC=y", "CONFIG_RTC_DRV_PL031=y", "CONFIG_RTC_HCTOSYS=y",
		"CONFIG_ARM64_4K_PAGES=y", "CONFIG_TCG_TIS=y", "CONFIG_UNMAP_KERNEL_AT_EL0=y", "CONFIG_SHADOW_CALL_STACK=y", "CONFIG_COMPAT=n",
	} {
		if !slices.Contains(arm, o) {
			t.Errorf("ARM: %s is missing", o)
		}
	}
	for _, o := range arm {
		if strings.Contains(o, "X86") || strings.Contains(o, "INTEL") || strings.Contains(o, "8250") {
			t.Errorf("ARM: %s", o)
		}
	}
	for _, o := range x86 {
		if strings.Contains(o, "ARM") || strings.Contains(o, "PL0") {
			t.Errorf("x86: %s", o)
		}
	}
	for _, c := range [][2]string{{"gpu", "arm64"}, {"gpu-amd", "arm64"}, {"cpu", "riscv64"}, {"other", "x86"}} {
		if o, err := fragment(c[0], c[1]); err == nil {
			t.Errorf("%s for %s: %d options", c[0], c[1], len(o))
		}
	}
}

// TestKernelKeepsMitigations uses a small stand-in for the Linux source.
// allnoconfig turns off what nobody asks for, so the script must ask for every
// protection that Linux has on by default.
func TestKernelKeepsMitigations(t *testing.T) {
	for arch, prefix := range map[string]string{"x86": "MITIGATION_", "arm64": "ARM64_ERRATUM_"} {
		t.Run(arch, func(t *testing.T) { testKernelKeepsMitigations(t, arch, prefix) })
	}
}

func testKernelKeepsMitigations(t *testing.T, arch, prefix string) {
	src, out := t.TempDir(), t.TempDir()
	write := func(name, text string) {
		t.Helper()
		path := filepath.Join(src, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	options, err := exec.Command("sh", checkConfig, "--fragment", "6", "cpu", arch).Output()
	if err != nil {
		t.Fatal(err)
	}
	// Like Linux: the last value counts, and "n" becomes a comment.
	write("Makefile", `VERSION = 6
allnoconfig:
	@awk -F= '{ v[$$1] = $$2 } END { for (o in v) print (v[o] == "n" ? "\# " o " is not set" : o "=" v[o]) }' \
		"$(KCONFIG_ALLCONFIG)" | grep -v TOO_NEW > "$(O)/.config"
`)
	var known strings.Builder
	for _, o := range strings.Fields(string(options)) {
		if name, _, ok := strings.Cut(o, "="); ok {
			known.WriteString("config " + strings.TrimPrefix(name, "CONFIG_") + "\n\tbool\n")
		}
	}
	write("Kconfig", known.String())
	required := ""
	for _, name := range requiredProtections(t, arch) {
		required += "config " + name + "\n\tbool \"" + name + "\"\n\tdefault y\n"
	}
	write("arch/"+arch+"/Kconfig", required+strings.ReplaceAll(`config MITIGATION_OLD
	bool "Old"
	default y
config MITIGATION_OF_NEXT_YEAR
	bool "New"
	depends on X86_64
	default y if X86_64
config MITIGATION_TOO_NEW
	bool "The compiler cannot do it"
	default y
config MITIGATION_SLOW
	bool "Off in Linux"
	default n
config OTHER
	bool "Something else"
	default y
`, "MITIGATION_", prefix))
	report, err := exec.Command("sh", checkConfig, src, "cpu", out, arch).CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, report)
	}
	data, err := os.ReadFile(filepath.Join(out, ".config"))
	if err != nil {
		t.Fatal(err)
	}
	config := "\n" + string(data)
	for option, want := range map[string]bool{
		"CONFIG_CPU_MITIGATIONS": true, "CONFIG_MITIGATION_OLD": true, "CONFIG_MITIGATION_OF_NEXT_YEAR": true,
		"CONFIG_MITIGATION_TOO_NEW": false, "CONFIG_MITIGATION_SLOW": false, "CONFIG_OTHER": false,
	} {
		if option != "CONFIG_CPU_MITIGATIONS" {
			option = strings.Replace(option, "MITIGATION_", prefix, 1)
		}
		if got := strings.Contains(config, "\n"+option+"=y\n"); got != want {
			t.Errorf("%s=y: %v, want %v", option, got, want)
		}
	}
	if !strings.Contains(string(report), "NOTE    CONFIG_"+prefix+"TOO_NEW=y") || strings.Contains(string(report), "OF_NEXT_YEAR") {
		t.Errorf("report:\n%s", report)
	}

	// A Linux that has another name for one of the required protections.
	last := map[string]string{"x86": "MITIGATION_TSA", "arm64": "ARM64_ERRATUM_3194386"}[arch]
	write("arch/"+arch+"/Kconfig", strings.Replace(required, "config "+last+"\n", "config "+last+"_NEW\n", 1))
	report, err = exec.Command("sh", checkConfig, src, "cpu", out, arch).CombinedOutput()
	if err == nil || !strings.Contains(string(report), "UNSAFE  CONFIG_"+last+" ") {
		t.Errorf("without %s: %v\n%s", last, err, report)
	}
}

// requiredProtections asks the script for the options that every kernel needs:
// an empty configuration has none of them.
func requiredProtections(t *testing.T, arch string) []string {
	t.Helper()
	file := filepath.Join(t.TempDir(), ".config")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("sh", checkConfig, "--protections", file, "cpu", arch).CombinedOutput()
	var names []string
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if f := strings.Fields(line); len(f) > 1 {
			names = append(names, strings.TrimPrefix(f[1], "CONFIG_"))
		}
	}
	if err == nil || len(names) < 12 {
		t.Fatalf("%v\n%s", err, out)
	}
	return names
}

// Without systemd, systemctl cannot answer. That must not stop a person from
// removing a half-installed Scuro on a default WSL distribution or in a container.
func TestAdmissionCheckWithoutSystemd(t *testing.T) {
	if _, err := os.Stat("/run/scuro/daemon.sock"); err == nil {
		t.Skip("a Scuro daemon runs on this host")
	}
	if out, err := runHostSetup(t, "exit 1", false, "check_admission"); err != nil {
		t.Fatalf("no systemd, no services: %v\n%s", err, out)
	}
	// With systemd up the strict path stays: a unit that cannot be read is an error.
	out, err := runHostSetup(t, "exit 1", true, "check_admission")
	if err == nil || !strings.Contains(out, "Could not check scuro.service") {
		t.Fatalf("systemd up, systemctl failing: %v\n%s", err, out)
	}
	// Stopped services pass.
	if out, err := runHostSetup(t, "echo inactive", true, "check_admission"); err != nil {
		t.Fatalf("stopped services: %v\n%s", err, out)
	}
	// A running service must be confirmed by the daemon. SU=false stands for a daemon that refuses.
	out, err = runHostSetup(t, "echo active", true, "check_admission")
	if err == nil || !strings.Contains(out, "Could not confirm that VMs are stopped") {
		t.Fatalf("a running service: %v\n%s", err, out)
	}
}

// The installers must look for the same QEMU as the helper.
func TestQEMUProgram(t *testing.T) {
	installer, err := os.ReadFile("install.sh")
	if err != nil {
		t.Fatal(err)
	}
	for machine, arch := range map[string]string{"x86_64": "amd64", "aarch64": "arm64"} {
		program, oldest, ok := vm.QEMU(arch)
		if !ok {
			t.Fatalf("no QEMU for %s", arch)
		}
		out, err := runHostSetup(t, "exit 1", true, "uname() { echo "+machine+"; }\nqemu_program")
		if err != nil || out != program+"\n" {
			t.Errorf("%s: %q, %v, want %s", machine, out, err, program)
		}
		if want := fmt.Sprintf("QEMU_OLDEST=%d.%d\n", oldest[0], oldest[1]); !strings.Contains(strings.ReplaceAll(string(installer), ";", "\n"), want) {
			t.Errorf("install.sh does not have %s for %s", strings.TrimSpace(want), machine)
		}
	}
}

func TestMissingControllers(t *testing.T) {
	file := filepath.Join(t.TempDir(), "cgroup.controllers")
	for _, text := range []string{"cpuset cpu io memory hugetlb pids rdma misc\n", "cpuset cpu io pids\n", "memory\n", "\n", ""} {
		if err := os.WriteFile(file, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
		want := strings.Join(helperipc.MissingControllers(text), " ")
		if out, err := runHostSetup(t, "exit 1", true, "missing_controllers '"+file+"'"); err != nil || out != want {
			t.Errorf("%q: %q, %v, want %q", text, out, err, want)
		}
	}
}

// The installer warns about a drop-in that hides its start command. The one
// that scuro peer enable writes has the same command, so it is no reason to warn.
func TestStartOverrides(t *testing.T) {
	dir := t.TempDir()
	unit := filepath.Join(dir, "scuro.service")
	dropins := filepath.Join(dir, "scuro.service.d")
	find := func() string {
		t.Helper()
		out, err := runHostSetup(t, "exit 1", true, "set -eu; start_overrides '"+unit+"' '"+dropins+"'")
		if err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		return out
	}
	write := func(path, text string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(unit, "[Service]\nExecStart=/usr/local/bin/scuro daemon -peers\nRestart=on-failure\n")
	if got := find(); got != "" {
		t.Fatalf("no drop-ins: %q", got)
	}
	if err := os.Mkdir(dropins, 0o755); err != nil {
		t.Fatal(err)
	}
	if got := find(); got != "" {
		t.Fatalf("an empty directory: %q", got)
	}
	write(filepath.Join(dropins, "80-scuro-peers.conf"), "# Managed by scuro peer\n[Service]\nExecStart=\nExecStart=/usr/local/bin/scuro daemon -peers\n")
	write(filepath.Join(dropins, "limits.conf"), "[Service]\nMemoryMax=1G\n")
	if got := find(); got != "" {
		t.Fatalf("the same command: %q", got)
	}
	other := filepath.Join(dropins, "60-peers.conf")
	for _, command := range []string{"/usr/local/bin/scuro daemon", "/usr/local/bin/scuro daemon -peers -verbose", "/usr/bin/scuro daemon -peers"} {
		write(other, "[Service]\nExecStart=\nExecStart="+command+"\n")
		if got := find(); got != other+"\n" {
			t.Errorf("%s: %q", command, got)
		}
	}
}

func TestGPUIdleCheckWithoutSystemd(t *testing.T) {
	units := t.TempDir()
	if out, err := runHostSetup(t, "exit 1", false, "check_gpu_idle "+units); err != nil {
		t.Fatalf("no systemd: %v\n%s", err, out)
	}
	if out, err := runHostSetup(t, "exit 1", true, "check_gpu_idle "+units); err == nil || !strings.Contains(out, "Could not check GPU handoffs") {
		t.Fatalf("systemd up, systemctl failing: %v\n%s", err, out)
	}
	// A card that is with Scuro still blocks, with or without systemd.
	if err := os.MkdirAll(filepath.Join(units, "multi-user.target.wants"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/dev/null", filepath.Join(units, "multi-user.target.wants", "scuro-gpu-reserve@0000:01:00.0.service")); err != nil {
		t.Fatal(err)
	}
	if out, err := runHostSetup(t, "exit 1", false, "check_gpu_idle "+units); err == nil || !strings.Contains(out, "0000:01:00.0") {
		t.Fatalf("a reserved card must block: %v\n%s", err, out)
	}
}

// A hand-over that failed leaves the card with the host, so it does not stop a
// removal. A card that did not come back does.
func TestGPUIdleCheckAfterAFailure(t *testing.T) {
	const card = "0000:01:00.0"
	for _, c := range []struct{ name, state, driver, says string }{
		{"handed over", "active", "vfio-pci", "sudo scuro gpu give " + card},
		{"handed over, no VM yet", "active", "", "sudo scuro gpu give " + card},
		{"in work", "activating", "nvidia", "sudo scuro gpu give " + card},
		{"a failed hand-over", "failed", "nvidia", ""},
		{"a failed return", "failed", "vfio-pci", "sudo scuro gpu take " + card + ", then sudo scuro gpu give " + card},
		{"a failed return, no driver", "failed", "", "sudo scuro gpu take " + card},
		{"a card that is gone", "failed", "gone", ""},
		{"given back", "inactive", "nvidia", ""},
	} {
		pci := t.TempDir()
		if c.driver != "gone" {
			if err := os.Mkdir(filepath.Join(pci, card), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		if c.driver != "gone" && c.driver != "" {
			if err := os.Symlink("../../../bus/pci/drivers/"+c.driver, filepath.Join(pci, card, "driver")); err != nil {
				t.Fatal(err)
			}
		}
		t.Setenv("SCURO_PCI_DIR", pci)
		out, err := runHostSetup(t, "echo scuro-gpu@"+card+".service loaded "+c.state+" x Scuro GPU hand-over", true, "set -eu; check_gpu_idle "+t.TempDir())
		if (err == nil) != (c.says == "") || !strings.Contains(out, c.says) || c.says == "" && out != "" {
			t.Errorf("%s: %v %q", c.name, err, out)
		}
	}
}

// A person without any Scuro program can check a release with ssh-keygen alone.
func TestOpenSSHReleaseSignature(t *testing.T) {
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("ssh-keygen is not installed")
	}
	dir := t.TempDir()
	key := filepath.Join(dir, "signer")
	if out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "test", "-f", key).CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen: %v\n%s", err, out)
	}
	pub, err := os.ReadFile(key + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	signers := filepath.Join(dir, "allowed")
	if err := os.WriteFile(signers, []byte("frizzoot "+strings.TrimSpace(string(pub))+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	rel := filepath.Join(dir, "release")
	if err := os.MkdirAll(rel, 0o755); err != nil {
		t.Fatal(err)
	}
	asset := filepath.Join(rel, "asset.bin")
	if err := os.WriteFile(asset, []byte("payload"), 0o644); err != nil {
		t.Fatal(err)
	}
	sums, err := exec.Command("sh", "-c", "cd "+rel+" && sha256sum asset.bin").Output()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rel, "SHA256SUMS"), sums, 0o644); err != nil {
		t.Fatal(err)
	}
	run := func(args ...string) (string, error) {
		out, err := exec.Command("sh", append([]string{signRelease}, args...)...).CombinedOutput()
		return string(out), err
	}
	if out, err := run("sign-ssh", rel, key); err != nil || !strings.Contains(out, "Signed:") {
		t.Fatalf("sign-ssh: %v\n%s", err, out)
	}
	if out, err := run("verify-ssh", rel, signers); err != nil || !strings.Contains(out, "Verified:") {
		t.Fatalf("verify-ssh: %v\n%s", err, out)
	}
	// A changed asset fails the checksum, and a changed list fails the signature.
	if err := os.WriteFile(asset, []byte("tampered"), 0o644); err != nil {
		t.Fatal(err)
	}
	if out, err := run("verify-ssh", rel, signers); err == nil {
		t.Fatalf("a changed asset must fail: %s", out)
	}
	if err := os.WriteFile(filepath.Join(rel, "SHA256SUMS"), []byte(strings.Replace(string(sums), "asset.bin", "other.bin", 1)), 0o644); err != nil {
		t.Fatal(err)
	}
	if out, err := run("verify-ssh", rel, signers); err == nil {
		t.Fatalf("a changed list must fail: %s", out)
	}
}

// A Debian purge deletes the data a plain removal keeps. It must stay inside the
// root it is given, skip a symbolic link, and not delete through a mount.
func TestPurgeDeletesData(t *testing.T) {
	root := t.TempDir()
	for _, d := range []string{"etc/scuro/keys", "var/lib/scuro/vaults", "var/lib/scuro-daemon", "var/log/scuro", "etc/systemd/system/scuro-firewall.service.d"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	nft := "etc/systemd/system/scuro-firewall.service.d/nft.conf"
	for _, f := range []string{"etc/scuro/users", "var/lib/scuro/vaults/v1", nft} {
		if err := os.WriteFile(filepath.Join(root, f), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// var/log/scuro is a link to a directory the purge must not touch.
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "keep"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(filepath.Join(root, "var/log/scuro")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "var/log/scuro")); err != nil {
		t.Fatal(err)
	}
	// var/lib/scuro-daemon is reported as a mount point.
	mounts := filepath.Join(root, "mountinfo")
	if err := os.WriteFile(mounts, []byte("1 0 3:1 / / rw - ext4 /dev/r rw\n1 2 3:4 / /var/lib/scuro-daemon/disk rw - ext4 /dev/x rw\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Without a readable mount list, nothing is deleted.
	for _, list := range []string{filepath.Join(root, "missing"), filepath.Join(root, "etc/scuro/users")} {
		out, err := purgeData(root, list)
		if err == nil || !strings.Contains(out, "Nothing was deleted") {
			t.Fatalf("mount list %s: %v\n%s", list, err, out)
		}
		if _, err := os.Stat(filepath.Join(root, "var/lib/scuro/vaults/v1")); err != nil {
			t.Fatalf("deleted without a mount list: %v", err)
		}
	}
	// Data left behind makes the purge fail, so the hook keeps the account.
	out, err := purgeData(root, mounts)
	if err == nil {
		t.Fatalf("purge_data reported a full purge with data left:\n%s", out)
	}
	for _, gone := range []string{"etc/scuro", "var/lib/scuro", nft, "etc/systemd/system/scuro-firewall.service.d"} {
		if _, err := os.Lstat(filepath.Join(root, gone)); err == nil {
			t.Errorf("%s still exists", gone)
		}
	}
	for _, kept := range []string{"var/lib/scuro-daemon", "var/log/scuro"} {
		if _, err := os.Lstat(filepath.Join(root, kept)); err != nil {
			t.Errorf("%s was deleted: %v", kept, err)
		}
	}
	if _, err := os.Stat(filepath.Join(outside, "keep")); err != nil {
		t.Errorf("a file behind a symbolic link was deleted: %v", err)
	}
	for _, want := range []string{"Left /var/lib/scuro-daemon", "Left /var/log/scuro"} {
		if !strings.Contains(string(out), want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
	// With nothing left, it succeeds.
	clean := t.TempDir()
	os.MkdirAll(filepath.Join(clean, "var/lib/scuro/vaults"), 0o755)
	if out, err := purgeData(clean, mounts); err != nil {
		t.Fatalf("clean purge: %v\n%s", err, out)
	}
	if _, err := os.Lstat(filepath.Join(clean, "var/lib/scuro")); err == nil {
		t.Error("var/lib/scuro still exists after a clean purge")
	}
	// Anything but purge changes nothing.
	for _, arg := range []string{"remove", "upgrade", "0", "1"} {
		if out, err := exec.Command("sh", "nfpm/scripts/postremove.sh", arg).CombinedOutput(); err != nil || len(out) != 0 {
			t.Errorf("%s: %v\n%s", arg, err, out)
		}
	}
}

// dpkg keeps the purge hook of a removed package. After a switch to a source or
// archive install, that hook must see that the data belongs to the other install.
func TestPurgeKnowsOtherInstalls(t *testing.T) {
	const owner, program, unit = "etc/scuro/installer", "usr/local/bin/scuro-helper", "etc/systemd/system/scuro.service"
	for _, c := range []struct {
		name  string
		files map[string]string // a value that starts with -> is a link
		other bool
	}{
		{"no install", nil, false},
		{"package", map[string]string{owner: "package\n"}, false},
		{"source", map[string]string{owner: "source\n"}, true},
		{"installer of a later version", map[string]string{owner: "container\n"}, true},
		{"empty name", map[string]string{owner: ""}, true},
		{"broken link as the name", map[string]string{owner: "->gone"}, true},
		{"source program without a name", map[string]string{program: "x"}, true},
		{"source program after a package", map[string]string{owner: "package\n", program: "x"}, true},
		{"program that is a broken link", map[string]string{program: "->gone"}, true},
		{"source unit", map[string]string{unit: "x"}, true},
		{"unit that is a broken link", map[string]string{unit: "->gone"}, true},
		{"masked unit of the package", map[string]string{owner: "package\n", unit: "->/dev/null"}, false},
		{"settings of the package", map[string]string{"etc/systemd/system/scuro-firewall.service.d/nft.conf": "x"}, false},
		{"uninstaller of an earlier source install", map[string]string{owner: "package\n", "usr/local/libexec/scuro/packaging/uninstall.sh": "x"}, false},
	} {
		root := t.TempDir()
		for name, text := range c.files {
			p := filepath.Join(root, name)
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				t.Fatal(err)
			}
			var err error
			if target, ok := strings.CutPrefix(text, "->"); ok {
				err = os.Symlink(target, p)
			} else {
				err = os.WriteFile(p, []byte(text), 0o644)
			}
			if err != nil {
				t.Fatal(err)
			}
		}
		out, err := purgeHook("if other_install \"$1\"; then echo other; else echo own; fi", root)
		if want := map[bool]string{true: "other\n", false: "own\n"}[c.other]; err != nil || out != want {
			t.Errorf("%s: got %q, want %q (%v)", c.name, out, want, err)
		}
	}
}

// purgeData runs the purge hook's purge_data on root with the mount list.
func purgeData(root, mounts string) (string, error) {
	return purgeHook("purge_data \"$1\" \"$2\"", root, mounts)
}

// purgeHook runs script in a shell that has the functions of the purge hook.
func purgeHook(script string, args ...string) (string, error) {
	cmd := exec.Command("sh", append([]string{"-c", ". ./nfpm/scripts/postremove.sh\n" + script, "sh"}, args...)...)
	cmd.Env = append(os.Environ(), "SCURO_POSTREMOVE_FUNCTIONS_ONLY=1")
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// The script stops the desktop and knows only the NVIDIA driver, so it must
// refuse any other card before it changes something.
func TestGPUHostRefusesUnsupportedCards(t *testing.T) {
	script, err := os.ReadFile("gpu-host.sh")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	card := func(addr, vendor, device string) {
		d := filepath.Join(dir, "bus/pci/devices", addr)
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
		for name, v := range map[string]string{"vendor": vendor, "device": device, "class": "0x030000"} {
			if err := os.WriteFile(filepath.Join(d, name), []byte(v+"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	// Without its main part, the script only checks the card.
	checks, _, ok := strings.Cut(string(script), "\nNV_MODULES=")
	if !ok {
		t.Fatal("gpu-host.sh has no NV_MODULES")
	}
	run := func(args ...string) string {
		t.Helper()
		sh := strings.ReplaceAll(checks, "/sys/", dir+"/") + "\necho \"use $GPU\"\n"
		cmd := exec.Command("sh", append([]string{"-c", sh, "sh"}, args...)...)
		cmd.Env = []string{"PATH=" + os.Getenv("PATH")}
		out, _ := cmd.CombinedOutput()
		return string(out)
	}
	const amd, old, nvidia = "0000:03:00.0", "0000:04:00.0", "0000:01:00.0"
	card(amd, "0x1002", "0x73bf")
	card(old, "0x10de", "0x1b80")
	for _, verb := range []string{"release", "reclaim", "take", "give", "revert", "reserve"} {
		for _, args := range [][]string{{verb}, {verb, amd}, {verb, old}} {
			if out := run(args...); strings.HasPrefix(out, "use ") || !strings.Contains(out, "only NVIDIA GPUs") {
				t.Errorf("%v: %q", args, out)
			}
		}
	}
	if out := run("status", amd); out != "use "+amd+"\n" {
		t.Errorf("status: %q", out)
	}
	card(nvidia, "0x10de", "0x2484")
	for _, args := range [][]string{{"take"}, {"take", nvidia}} {
		if out := run(args...); out != "use "+nvidia+"\n" {
			t.Errorf("%v beside unsupported cards: %q", args, out)
		}
	}
}

// After an update of the driver packages, nvidia-smi fails and prints why. That is
// not a program on the card. A take that could not be undone must leave the desktop.
func TestGPUTakeAfterADriverUpdate(t *testing.T) {
	script, err := os.ReadFile("gpu-host.sh")
	if err != nil {
		t.Fatal(err)
	}
	const smi, desktop = "nvidia-smi", "systemctl stop display-manager"
	for _, c := range []struct {
		name, smi, modinfo string
		ok, stops          bool
		says               string
	}{
		{"free", "exit 0", "exit 0", true, true, "released"},
		{"another version", "echo 'Failed to initialize NVML: Driver/library version mismatch'; exit 18", "exit 0", true, true, "released"},
		{"a program", "echo '12, python3'", "exit 0", false, true, "12, python3"},
		{"no driver for this kernel", "exit 18", "exit 1", false, false, "Reboot the host first"},
	} {
		dir := t.TempDir()
		for path, text := range map[string]string{
			"bus/pci/devices/0000:01:00.0/class":  "0x030000\n",
			"bus/pci/devices/0000:01:00.0/vendor": "0x10de\n",
			"bus/pci/devices/0000:01:00.0/device": "0x2484\n",
			"modules":                             "nvidia_drm 1 0\nnvidia 1 1 nvidia_drm\n",
			"run/log":                             "",
			"bin/id":                              "#!/bin/sh\necho 0\n",
			"bin/lsmod":                           "#!/bin/sh\ncat \"$T/modules\"\n",
			"bin/modinfo":                         "#!/bin/sh\n" + c.modinfo + "\n",
			"bin/modprobe":                        "#!/bin/sh\nif [ \"$1\" = -r ]; then sed -i \"/^$2 /d\" \"$T/modules\"; else echo \"$1 1 0\" >>\"$T/modules\"; fi\n",
			"bin/systemctl":                       "#!/bin/sh\necho \"systemctl $*\" >>\"$T/run/log\"\n[ \"$1\" != is-active ] || ! grep -q 'stop display-manager' \"$T/run/log\"\n",
			"bin/" + smi:                          "#!/bin/sh\n" + c.smi + "\n",
		} {
			path = filepath.Join(dir, path)
			if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte(text), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		sh := strings.NewReplacer("/sys/", dir+"/", "/run/", dir+"/run/").Replace(string(script))
		cmd := exec.Command("sh", "-c", sh, "sh", "take", "0000:01:00.0")
		cmd.Env = []string{"PATH=" + filepath.Join(dir, "bin") + ":" + os.Getenv("PATH"), "T=" + dir}
		out, err := cmd.CombinedOutput()
		log, _ := os.ReadFile(filepath.Join(dir, "run/log"))
		if (err == nil) != c.ok || !strings.Contains(string(out), c.says) || strings.Contains(string(log), desktop) != c.stops {
			t.Errorf("%s: %v\n%s\n%s", c.name, err, out, log)
		}
		if back := strings.Contains(string(log), "systemctl start display-manager"); back != (c.stops && !c.ok) {
			t.Errorf("%s: the desktop came back: %v\n%s", c.name, back, log)
		}
	}
}

// Anyone on the host can start a program with the arguments of a VM. Only the
// device node says who has the card.
func TestGPUIsWithAVM(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root: the device node of a free card belongs to root")
	}
	script, err := os.ReadFile("gpu-host.sh")
	if err != nil {
		t.Fatal(err)
	}
	_, rest, ok := strings.Cut(string(script), "\nvm_has_card() {")
	body, _, end := strings.Cut(rest, "\n}\n")
	if !ok || !end {
		t.Fatal("gpu-host.sh has no vm_has_card")
	}
	dir := t.TempDir()
	node := filepath.Join(dir, "vfio", "12")
	os.MkdirAll(filepath.Dir(node), 0o755)
	if err := os.WriteFile(node, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	os.Symlink("../../kernel/iommu_groups/12", filepath.Join(dir, "iommu_group"))
	hasCard := func() bool {
		t.Helper()
		cmd := exec.Command("sh", "-euc", "vm_has_card() {"+strings.ReplaceAll(body, "/dev/vfio", dir+"/vfio")+"\n}\nif vm_has_card; then echo yes; else echo no; fi", "sh", "vfio-pci,host=0000:01:00.0")
		cmd.Env = append(os.Environ(), "DEV="+dir, "GPU=0000:01:00.0")
		out, err := cmd.CombinedOutput()
		if err != nil || string(out) != "yes\n" && string(out) != "no\n" {
			t.Fatalf("%q, %v", out, err)
		}
		return string(out) == "yes\n"
	}
	if hasCard() {
		t.Error("a free card counts as used by a VM")
	}
	f, err := os.Open(node)
	if err != nil {
		t.Fatal(err)
	}
	if !hasCard() {
		t.Error("a card that a program has open counts as free")
	}
	f.Close()
	const oPath = 0o10000000 // any user can hold a file this way
	fd, err := syscall.Open(node, oPath|syscall.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	if hasCard() {
		t.Error("a program that did not open the card counts as a VM")
	}
	syscall.Close(fd)
	os.Chown(node, 64000, 64000)
	if !hasCard() {
		t.Error("a card that was given to a VM counts as free")
	}
	os.Remove(node)
	if hasCard() {
		t.Error("a card without a device node counts as used by a VM")
	}
}

// A machine's encrypted vault can need the exact driver volume that is
// installed, so a new build of the same name never replaces it.
func TestInstalledDriverVolumeStays(t *testing.T) {
	root := t.TempDir()
	installed := filepath.Join(root, "installed", "volumes")
	script, err := os.ReadFile(buildVolume)
	if err != nil {
		t.Fatal(err)
	}
	ui, err := os.ReadFile("ui.sh")
	if err != nil {
		t.Fatal(err)
	}
	const folder = "DEST=/var/lib/scuro/volumes/"
	if strings.Count(string(script), folder) != 1 {
		t.Fatal("build-volume.sh has another install directory")
	}
	stub := "#!/bin/sh\n"
	for name, data := range map[string]string{
		"images/build-volume.sh": strings.Replace(string(script), folder, "DEST="+installed+"/", 1),
		"packaging/ui.sh":        string(ui),
		"driver.json":            `{"vendor":"nvidia"}`,
		"tree/file":              "first",
		"bin/sudo":               stub + `exec "$@"`,
		// Only root can give files to root.
		"bin/install":    stub + `for a do shift; case $a in -o|-g|root) ;; *) set -- "$@" "$a" ;; esac; done; PATH=$REAL_PATH exec install "$@"`,
		"bin/mkfs.erofs": stub + `while [ $# -gt 2 ]; do shift; done; cat "$2/file" > "$1"`,
		// Each line of $MV_FAIL is one failed move to the volume's name.
		"bin/mv":          stub + `for to do :; done; case $to in */nv) if [ -s "$MV_FAIL" ]; then sed -i 1d "$MV_FAIL"; exit 1; fi ;; esac; PATH=$REAL_PATH exec mv "$@"`,
		"bin/veritysetup": stub + `for raw do :; done; printf 'Root hash: %s\nSalt: 00\n' "$(sha256sum < "$raw" | cut -c1-64)"`,
		"bin/scuro":       stub + `for dir do :; done; echo "$TEST_KEY" > "$dir/manifest.sig"`,
	} {
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(data), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	moves := filepath.Join(root, "moves")
	build := func(files, key, driver string) (string, string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(root, "tree", "file"), []byte(files), 0o644); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("sh", filepath.Join(root, "images", "build-volume.sh"), "nv", filepath.Join(root, "tree"))
		cmd.Env = append(os.Environ(), "PATH="+filepath.Join(root, "bin")+":"+os.Getenv("PATH"), "REAL_PATH="+os.Getenv("PATH"),
			"SCURO_BUILD_DIR="+filepath.Join(root, "build"), "SCURO_VOLUME_BUILDER="+filepath.Join(root, "bin", "scuro"),
			"SCURO_VOLUME_DRIVER="+driver, "TEST_KEY="+key, "MV_FAIL="+moves)
		broken, _ := os.ReadFile(moves)
		out, err := cmd.CombinedOutput()
		if (err == nil) != (len(broken) == 0) {
			t.Fatalf("%v\n%s", err, out)
		}
		raw, err := os.ReadFile(filepath.Join(installed, "nv", "volume.raw"))
		if err != nil {
			t.Fatal(err)
		}
		sig, err := os.ReadFile(filepath.Join(installed, "nv", "manifest.sig"))
		if err != nil {
			t.Fatal(err)
		}
		if ents, err := os.ReadDir(installed); err != nil || len(ents) != 1 {
			t.Fatalf("work files are left: %v %v", ents, err)
		}
		return strings.TrimRight(string(raw), "\x00") + " " + strings.TrimSpace(string(sig)), string(out)
	}
	driver := filepath.Join(root, "driver.json")
	for _, c := range []struct{ files, key, driver, want, says string }{
		{"first", "key1", driver, "first key1", "Installed the volume nv"},
		{"first", "key1", driver, "first key1", "Installed the volume nv"},
		{"second", "key1", driver, "first key1", "Kept the installed driver volume nv"},
		{"first", "key2", driver, "first key2", "Installed the volume nv"},
		{"second", "key2", "", "second key2", "Installed the volume nv"}, // a data volume
	} {
		if got, out := build(c.files, c.key, c.driver); got != c.want || !strings.Contains(out, c.says) {
			t.Errorf("%+v: %q\n%s", c, got, out)
		}
	}
	// The new files cannot take the name, and at first neither can the old ones.
	if err := os.WriteFile(moves, []byte("1\n2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got, out := build("third", "key2", ""); got != "second key2" || !strings.Contains(out, "Cannot install the volume nv") {
		t.Errorf("a failed install left %q\n%s", got, out)
	}
}

// A source install, a release archive and the packages all give scuro build the
// same recipes. They copy them with copy_recipes.
func TestInstalledRecipes(t *testing.T) {
	dir := t.TempDir()
	defaults, err := imagebuild.PackageDefaults("../images/mkosi/mkosi.conf")
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "defaults.json")
	if err := os.WriteFile(file, defaults, 0o600); err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(dir, "my share")
	cmd := exec.Command("sh", "-c", `. ./host-setup.sh; umask 077; copy_recipes .. "$1" "$2"`, "sh", file, dest)
	if out, err := cmd.CombinedOutput(); err != nil || len(out) > 0 {
		t.Fatalf("%v: %s", err, out)
	}
	if !imagebuild.HasPackageDefaults(dest) {
		t.Error("scuro build does not see the recipes")
	}
	if _, err := imagebuild.LoadDefaults(dest); err != nil {
		t.Error(err)
	}
	for _, recipe := range []string{"base", "workbench"} {
		for _, name := range []string{"spec.json", "workload.json", "policy.json"} {
			path := filepath.Join("images", recipe, name)
			got, err := os.ReadFile(filepath.Join(dest, path))
			want, werr := os.ReadFile(filepath.Join("..", path))
			if err != nil || werr != nil || string(got) != string(want) {
				t.Errorf("%s: %v %v", path, err, werr)
			}
		}
	}
	// Every user of the host can read them, whatever the umask of the installer.
	filepath.WalkDir(dest, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			t.Fatal(err)
		}
		st, err := d.Info()
		if err != nil {
			t.Fatal(err)
		}
		if want := map[bool]fs.FileMode{true: 0o755, false: 0o644}[d.IsDir()]; st.Mode().Perm() != want {
			t.Errorf("%s has mode %v", path, st.Mode().Perm())
		}
		return nil
	})
	for _, script := range []string{"install.sh", filepath.Join("..", "tools", "release", "build-packages.sh")} {
		if text, err := os.ReadFile(script); err != nil || !strings.Contains(string(text), "copy_recipes ") {
			t.Errorf("%s does not install the recipes (%v)", script, err)
		}
	}
}
