package doctor

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"scuro/internal/helperipc"
)

// fakeHost builds a directory tree that looks like a capable host.
func fakeHost(t *testing.T) Env {
	root := t.TempDir()
	for _, d := range []string{"dev", "sys/fs/cgroup", "sys/kernel/iommu_groups/1", "lib/modules/6.1.0", "etc", "tools", "run/systemd/system"} {
		os.MkdirAll(filepath.Join(root, d), 0o755)
	}
	os.Chmod(root, 0o755)
	for _, f := range []string{"dev/kvm", "dev/vhost-vsock"} {
		os.WriteFile(filepath.Join(root, f), nil, 0o644)
	}
	os.WriteFile(filepath.Join(root, "sys/fs/cgroup/cgroup.controllers"), []byte("cpuset cpu io memory hugetlb pids rdma misc\n"), 0o644)
	os.WriteFile(filepath.Join(root, "etc/resolv.conf"), []byte("nameserver 9.9.9.9\n"), 0o644)
	tools := filepath.Join(root, "tools")
	for _, n := range []string{"qemu-system-x86_64", "nft", "systemctl", "setpriv", "mkfs.ext4", "mkosi", "debootstrap", "mkfs.erofs", "veritysetup", "ssh", "swtpm", "qemu-img"} {
		os.WriteFile(filepath.Join(tools, n), []byte("#!/bin/sh\n"), 0o755)
	}
	os.MkdirAll(filepath.Join(root, "usr/share/OVMF"), 0o755)
	for _, f := range []string{"OVMF_CODE_4M.fd", "OVMF_VARS_4M.fd"} {
		os.WriteFile(filepath.Join(root, "usr/share/OVMF", f), nil, 0o644)
	}
	return Env{Root: root, ToolDirs: []string{tools}, Owner: uint32(os.Getuid()), Kernel: "6.1.0", PackageManager: "dnf", Arch: "amd64", PageSize: 4096,
		Trusted: func(string) error { return nil }, // the parents of a temporary directory are not
		Run: func(name string, args ...string) string {
			if filepath.Base(name) == "mkfs.erofs" {
				return "Usage: mkfs.erofs [OPTIONS] FILE SOURCE\n  --tar=f  generate EROFS from a tar stream\n"
			}
			return "QEMU emulator version 9.0.0"
		}}
}

// addGPU gives the fake host a graphics card.
func addGPU(t *testing.T, e Env, vendor, device string) {
	t.Helper()
	dir := filepath.Join(e.Root, "sys/bus/pci/devices/0000:01:00.0")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, v := range map[string]string{"vendor": vendor, "device": device, "class": "0x030000"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(v+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func msgs(rs []Result, l Level) string {
	var out []string
	for _, r := range rs {
		if r.Level == l {
			out = append(out, strings.TrimSpace(r.Msg+" "+r.Hint))
		}
	}
	return strings.Join(out, "\n")
}

func TestCapableHost(t *testing.T) {
	e := fakeHost(t)
	rs := Run(e)
	for _, r := range rs {
		if r.Level != OK {
			t.Errorf("unexpected finding: %s", r.Msg)
		}
	}
}

// Doctor runs with sudo too, so it runs nothing by a bare name, which $PATH
// would decide, and nothing that someone else can change.
func TestDoctorRunsOnlyTrustedProgramsByFullPath(t *testing.T) {
	e := fakeHost(t)
	e.CheckPeers = true
	var ran []string
	e.Run = func(name string, _ ...string) string {
		ran = append(ran, name)
		return ""
	}
	Run(e)
	if len(ran) < 4 {
		t.Fatalf("ran only %q", ran)
	}
	for _, name := range ran {
		if filepath.Dir(name) != e.ToolDirs[0] {
			t.Errorf("ran %q", name)
		}
	}
	ran = nil
	e.Trusted = func(string) error { return errors.New("can be changed by others") }
	Run(e)
	if len(ran) != 0 {
		t.Errorf("ran %q without trust", ran)
	}
}

func TestNameserverLines(t *testing.T) {
	for conf, want := range map[string]bool{
		"nameserver 9.9.9.9\n": true, "search x\n\tnameserver\t9.9.9.9": true, "  nameserver 9.9.9.9": true,
		"": false, "# nameserver 9.9.9.9\n": false, "nameserver\n": false, "search nameserver 1\n": false,
	} {
		if got := hasNameserver(conf); got != want {
			t.Errorf("%q: %v", conf, got)
		}
	}
}

// The installer stops without swtpm and the default Debian VM cannot start
// without it, so doctor reports it as an error, with the install hint.
func TestNoSwtpmIsAnError(t *testing.T) {
	e := fakeHost(t)
	os.Remove(filepath.Join(e.Root, "tools/swtpm"))
	rs := Run(e)
	if !strings.Contains(msgs(rs, Bad), "swtpm is not installed. The default Debian VM") {
		t.Errorf("missing error:\n%s", msgs(rs, Bad))
	}
	if strings.Contains(msgs(rs, Warn), "swtpm") {
		t.Error("a missing swtpm is reported twice")
	}
	if Worst(rs) != Bad {
		t.Error("worst level is not Bad")
	}
}

// The IOMMU matters only to a host with a card that VMs can use. Another card
// is not a fault, because CPU VMs do not need one.
func TestGPUFindings(t *testing.T) {
	for _, c := range []struct {
		name, vendor, device string
		iommu                bool
		level                Level
		want                 string
	}{
		{"supported card", "0x10de", "0x2484", true, OK, "IOMMU active, and a supported GPU"},
		{"supported card without IOMMU", "0x10de", "0x2484", false, Warn, "No IOMMU groups"},
		{"AMD card", "0x1002", "0x73bf", true, OK, "only CPU VMs can run"},
		{"AMD card without IOMMU", "0x1002", "0x73bf", false, OK, "only CPU VMs can run"},
		{"no card", "", "", false, OK, "only CPU VMs can run"},
	} {
		e := fakeHost(t)
		if c.vendor != "" {
			addGPU(t, e, c.vendor, c.device)
		}
		if !c.iommu {
			os.RemoveAll(filepath.Join(e.Root, "sys/kernel/iommu_groups/1"))
		}
		rs := Run(e)
		if got := msgs(rs, c.level); !strings.Contains(got, c.want) {
			t.Errorf("%s: missing %q in:\n%s", c.name, c.want, got)
		}
		if c.level == OK && Worst(rs) != OK {
			t.Errorf("%s: unexpected finding:\n%s", c.name, msgs(rs, Warn))
		}
	}
}

func TestMissingThings(t *testing.T) {
	e := fakeHost(t)
	addGPU(t, e, "0x10de", "0x2484")
	os.Remove(filepath.Join(e.Root, "dev/kvm"))
	os.Remove(filepath.Join(e.Root, "tools/nft"))
	os.Remove(filepath.Join(e.Root, "tools/mkosi"))
	os.Remove(filepath.Join(e.Root, "tools/debootstrap"))
	os.Remove(filepath.Join(e.Root, "tools/veritysetup"))
	os.RemoveAll(filepath.Join(e.Root, "lib/modules/6.1.0"))
	os.RemoveAll(filepath.Join(e.Root, "sys/kernel/iommu_groups/1"))
	os.WriteFile(filepath.Join(e.Root, "etc/resolv.conf"), nil, 0o644)
	rs := Run(e)
	bad := msgs(rs, Bad)
	for _, want := range []string{"/dev/kvm is missing", "nft is not installed Install the package: nftables", "Restart the host", "No nameserver"} {
		if !strings.Contains(bad, want) {
			t.Errorf("missing failure %q in:\n%s", want, bad)
		}
	}
	warn := msgs(rs, Warn)
	for _, want := range []string{"No IOMMU groups", "veritysetup", "Install the packages: veritysetup"} {
		if !strings.Contains(warn, want) {
			t.Errorf("missing warning %q in:\n%s", want, warn)
		}
	}
	if strings.Contains(warn, "mkosi") {
		t.Errorf("mkosi is optional, but it is a warning:\n%s", warn)
	}
	if Worst(rs) != Bad {
		t.Error("worst level is not Bad")
	}
}

func TestDoctorImageBuildTools(t *testing.T) {
	// Clean package install: mkfs.erofs (--tar) and veritysetup present, no debootstrap/mkosi.
	e := fakeHost(t)
	os.Remove(filepath.Join(e.Root, "tools/debootstrap"))
	os.Remove(filepath.Join(e.Root, "tools/mkosi"))
	rs := Run(e)
	if Worst(rs) != OK {
		t.Fatalf("clean package install should have no warnings:\n%s", msgs(rs, Warn))
	}
	ok := msgs(rs, OK)
	if !strings.Contains(ok, "image build tools: mkfs.erofs (--tar) veritysetup") || !strings.Contains(ok, "only needed for source Debian builds") {
		t.Fatalf("unexpected image build tool messages:\n%s", ok)
	}

	// Older mkfs.erofs without --tar warns clearly.
	e.Run = func(name string, args ...string) string {
		if filepath.Base(name) == "mkfs.erofs" {
			return "Usage: mkfs.erofs [OPTIONS] FILE SOURCE\n"
		}
		return "QEMU emulator version 9.0.0"
	}
	if w := msgs(Run(e), Warn); !strings.Contains(w, "does not support --tar") || !strings.Contains(w, "Upgrade erofs-utils to version 1.7 or newer with --tar support.") {
		t.Fatalf("expected --tar warning and upgrade hint, got:\n%s", w)
	}
}

func TestUntrustedProgram(t *testing.T) {
	e := fakeHost(t)
	e.Trusted = nil
	os.Chmod(filepath.Join(e.Root, "tools/qemu-system-x86_64"), 0o777)
	if b := msgs(Run(e), Bad); !strings.Contains(b, "not safe for a root service") || !strings.Contains(b, "mode 777") {
		t.Errorf("a world-writable QEMU was accepted:\n%s", b)
	}
}

func TestOldQEMU(t *testing.T) {
	e := fakeHost(t)
	e.Run = func(string, ...string) string { return "QEMU emulator version 4.2.1" }
	if w := msgs(Run(e), Warn); !strings.Contains(w, "QEMU 4.2 is too old") {
		t.Errorf("no old-QEMU warning:\n%s", w)
	}
}

func TestImportToolsAreOnlyWarnings(t *testing.T) {
	e := fakeHost(t)
	os.Remove(filepath.Join(e.Root, "tools/qemu-img"))
	os.RemoveAll(filepath.Join(e.Root, "usr/share/OVMF"))
	rs := Run(e)
	w := msgs(rs, Warn)
	if !strings.Contains(w, "qemu-img is not installed. scuro import reads only raw disks, not qcow2, vmdk, vhdx or vdi Install the package: qemu-img") || !strings.Contains(w, "No OVMF firmware found. Imported VMs that use UEFI cannot start Install the package: edk2-ovmf") {
		t.Errorf("warnings:\n%s", w)
	}
	for _, r := range rs {
		if r.Level == Bad && (strings.Contains(r.Msg, "qemu-img") || strings.Contains(r.Msg, "OVMF")) {
			t.Errorf("import tools must not be fatal: %s", r.Msg)
		}
	}
}

func TestOldWSLKernelSaysUpdate(t *testing.T) {
	e := fakeHost(t)
	e.Kernel = "5.15.153.1-microsoft-standard-WSL2" // no /lib/modules for it
	os.Remove(filepath.Join(e.Root, "dev/vhost-vsock"))
	os.Remove(filepath.Join(e.Root, "sys/fs/cgroup/cgroup.controllers"))
	os.RemoveAll(filepath.Join(e.Root, "sys/kernel/iommu_groups/1"))
	rs := Run(e)
	bad := msgs(rs, Bad)
	for _, want := range []string{"has no vhost_vsock", "mixed v1/v2 layout"} {
		if !strings.Contains(bad, want) {
			t.Errorf("missing %q in:\n%s", want, bad)
		}
	}
	if n := strings.Count(bad, "wsl --update"); n != 2 {
		t.Errorf("want the WSL update hint on both failures, got %d in:\n%s", n, bad)
	}
	if strings.Contains(bad, "Restart the host") {
		t.Errorf("an old WSL kernel must not be told to reboot:\n%s", bad)
	}
	if w := msgs(rs, Warn); !strings.Contains(w, "Only CPU VMs can run") {
		t.Errorf("missing the WSL2 CPU-only note in:\n%s", w)
	}
}

func TestWSLSettingsHints(t *testing.T) {
	e := fakeHost(t)
	e.Kernel = "6.18.58.1-microsoft-standard-WSL2"
	os.MkdirAll(filepath.Join(e.Root, "lib/modules", e.Kernel), 0o755)
	os.Remove(filepath.Join(e.Root, "dev/kvm"))
	os.RemoveAll(filepath.Join(e.Root, "run/systemd"))
	bad := msgs(Run(e), Bad)
	for _, want := range []string{"nestedVirtualization=true", ".wslconfig", "systemd=true", "/etc/wsl.conf"} {
		if !strings.Contains(bad, want) {
			t.Errorf("missing %q in:\n%s", want, bad)
		}
	}
	if strings.Contains(bad, "load the kvm module") {
		t.Errorf("WSL must not get the bare-metal hint:\n%s", bad)
	}
}

func TestCurrentWSLKernelPasses(t *testing.T) {
	e := fakeHost(t)
	e.Kernel = "6.18.58.1-microsoft-standard-WSL2"
	os.MkdirAll(filepath.Join(e.Root, "lib/modules", e.Kernel), 0o755)
	os.RemoveAll(filepath.Join(e.Root, "sys/kernel/iommu_groups/1"))
	rs := Run(e)
	for _, r := range rs {
		if r.Level == Bad {
			t.Errorf("unexpected failure: %s", r.Msg)
		}
	}
	if strings.Contains(msgs(rs, Bad)+msgs(rs, Warn), "wsl --update") {
		t.Error("a current WSL kernel must not be told to update")
	}
}

func TestMissingModulesOffWSLStillSaysRestart(t *testing.T) {
	e := fakeHost(t)
	e.Kernel = "7.2.11-arch1-1"
	os.Remove(filepath.Join(e.Root, "dev/vhost-vsock"))
	if bad := msgs(Run(e), Bad); !strings.Contains(bad, "Restart the host") {
		t.Errorf("missing the restart hint in:\n%s", bad)
	}
}

func TestPeerChecks(t *testing.T) {
	e := fakeHost(t)
	// No paired hosts: no peer findings at all.
	for _, r := range Run(e) {
		if strings.Contains(r.Msg, "paired") {
			t.Fatalf("peer finding without peers: %s", r.Msg)
		}
	}
	os.MkdirAll(filepath.Join(e.Root, "var/lib/scuro"), 0o755)
	os.MkdirAll(filepath.Join(e.Root, "etc/scuro"), 0o755)
	fp := strings.Repeat("ab", 32)
	os.WriteFile(filepath.Join(e.Root, "var/lib/scuro/peers.json"), []byte(`{"version":2,"peers":[{"name":"lab","address":"10.0.0.21:7747","fingerprint":"`+fp+`","paired_at":"2026-11-15T00:00:00Z"}]}`), 0o644)
	e.Run = func(name string, a ...string) string {
		if filepath.Base(name) == "systemctl" {
			return "ExecStart=/usr/local/bin/scuro daemon\n"
		}
		return "QEMU emulator version 9.0.0"
	}
	w := msgs(Run(e), Warn)
	for _, want := range []string{"not started with peers on", "firewall has no confirmed route to lab", "scuro peer ping lab"} {
		if !strings.Contains(w, want) {
			t.Errorf("missing warning %q in:\n%s", want, w)
		}
	}
	// An installed unit is insufficient until its watcher is active.
	active := false
	e.Run = func(name string, a ...string) string {
		if filepath.Base(name) == "systemctl" {
			if a[0] == "is-active" {
				if active {
					return "active\n"
				}
				return "inactive\n"
			}
			return "{ path=/usr/local/bin/scuro ; argv[]=/usr/local/bin/scuro daemon -peers ; }\n"
		}
		return "QEMU emulator version 9.0.0"
	}
	os.MkdirAll(filepath.Join(e.Root, "etc/systemd/system"), 0o755)
	os.WriteFile(filepath.Join(e.Root, "etc/systemd/system/scuro-firewall-refresh.path"), []byte("[Path]\n"), 0o644)
	if w := msgs(Run(e), Warn); !strings.Contains(w, "firewall has no confirmed route") {
		t.Fatalf("inactive watcher was treated as coverage:\n%s", w)
	}
	active = true
	w = msgs(Run(e), Warn)
	if strings.Contains(w, "peers on") || strings.Contains(w, "firewall has no confirmed route") {
		t.Errorf("warnings remain:\n%s", w)
	}
	os.WriteFile(filepath.Join(e.Root, "etc/scuro/peers.disabled"), nil, 0o644)
	if w := msgs(Run(e), Warn); !strings.Contains(w, "firewall has no confirmed route") {
		t.Fatalf("disabled marker was ignored:\n%s", w)
	}
}

func TestPeerChecksSSHPeer(t *testing.T) {
	e := fakeHost(t)
	os.MkdirAll(filepath.Join(e.Root, "var/lib/scuro"), 0o755)
	os.MkdirAll(filepath.Join(e.Root, "etc/scuro"), 0o755)
	fp := strings.Repeat("ab", 32)
	os.WriteFile(filepath.Join(e.Root, "var/lib/scuro/peers.json"), []byte(`{"version":2,"peers":[{"name":"lab","address":"ssh://admin@10.0.0.21","fingerprint":"`+fp+`","paired_at":"2026-11-15T00:00:00Z"}]}`), 0o644)
	e.Run = func(name string, a ...string) string {
		if filepath.Base(name) == "systemctl" {
			return "ExecStart=/usr/local/bin/scuro daemon -peers\n"
		}
		return "QEMU emulator version 9.0.0"
	}
	// The daemon dials the ssh port, so the firewall check applies to it too.
	if w := msgs(Run(e), Warn); !strings.Contains(w, "firewall has no confirmed route to lab") {
		t.Errorf("no firewall warning for an ssh peer:\n%s", w)
	}
	// A range opened by hand covers it as before.
	os.WriteFile(filepath.Join(e.Root, "etc/scuro/firewall.json"), []byte(`{"router_uid":982,"vm_uid_first":64000,"vm_uid_last":64015,"allow_internal":["10.0.0.0/24"]}`), 0o644)
	if w := msgs(Run(e), Warn); strings.Contains(w, "firewall has no confirmed route") {
		t.Errorf("a range that covers the peer still warns:\n%s", w)
	}
	os.Remove(filepath.Join(e.Root, "etc/scuro/firewall.json"))
	// A host that does not listen needs no ufw reminder.
	for _, r := range Run(e) {
		if strings.Contains(r.Msg, "ufw") {
			t.Errorf("ufw reminder without a listener: %s", r.Msg)
		}
	}
}

func TestExplicitPeerChecksBeforePairing(t *testing.T) {
	e := fakeHost(t)
	e.CheckPeers = true
	e.PeerIdentity = func() error { return errors.New("helper: cannot load the peer identity key") }
	e.Run = func(name string, a ...string) string {
		if filepath.Base(name) == "systemctl" && a[0] == "show" {
			return "{ path=/usr/bin/scuro ; argv[]=/usr/bin/scuro daemon -peers=false ; }"
		}
		return ""
	}
	w := msgs(Run(e), Warn)
	for _, want := range []string{"not started with peers on", "firewall refresh is inactive", "cannot load the peer identity key"} {
		if !strings.Contains(w, want) {
			t.Errorf("missing warning %q in:\n%s", want, w)
		}
	}
}

// An installer that was cut off blocks every start, so doctor says it first.
func TestUnfinishedInstall(t *testing.T) {
	for marker, want := range map[string]string{
		helperipc.PackageMarker:    "A Scuro package install is not finished. VMs cannot start",
		helperipc.SourceMarker:     "The Scuro installer is not finished. VMs cannot start",
		helperipc.UnfinishedMarker: "The last Scuro install did not finish. VMs cannot start",
	} {
		e := fakeHost(t)
		if err := os.MkdirAll(filepath.Join(e.Root, marker), 0o755); err != nil {
			t.Fatal(err)
		}
		if rs := Run(e); rs[0].Level != Bad || rs[0].Msg != want || !strings.Contains(rs[0].Hint, "again") || rs[0].GroupOf() != Required {
			t.Errorf("%s: doctor says %+v", marker, rs[0])
		}
	}
}

// armHost is a capable ARM host without the things that only x86 needs.
func armHost(t *testing.T) Env {
	e := fakeHost(t)
	e.Arch, e.PageSize = "arm64", 16384
	os.Rename(filepath.Join(e.Root, "tools/qemu-system-x86_64"), filepath.Join(e.Root, "tools/qemu-system-aarch64"))
	os.Remove(filepath.Join(e.Root, "tools/qemu-img"))
	os.RemoveAll(filepath.Join(e.Root, "usr/share/OVMF"))
	os.RemoveAll(filepath.Join(e.Root, "sys/kernel/iommu_groups/1"))
	os.MkdirAll(filepath.Join(e.Root, "proc"), 0o755)
	os.WriteFile(filepath.Join(e.Root, "proc/cpuinfo"), []byte("processor\t: 0\nBogoMIPS\t: 108.00\nFeatures\t: fp asimd evtstrm aes pmull sha1\n"), 0o644)
	return e
}

func TestARMHost(t *testing.T) {
	rs := Run(armHost(t))
	for _, r := range rs {
		if r.Level != OK {
			t.Errorf("unexpected finding: %s", r.Msg)
		}
	}
	ok := msgs(rs, OK)
	for _, want := range []string{"memory pages of 16 KiB", "qemu-system-aarch64: ", "cannot have a GPU"} {
		if !strings.Contains(ok, want) {
			t.Errorf("missing %q in:\n%s", want, ok)
		}
	}
	for _, not := range []string{"x86", "IOMMU", "NVIDIA", "OVMF", "VT-x"} {
		if strings.Contains(ok, not) {
			t.Errorf("%q on an ARM host:\n%s", not, ok)
		}
	}
}

func TestARMHostProblems(t *testing.T) {
	e := armHost(t)
	os.Remove(filepath.Join(e.Root, "dev/kvm"))
	os.WriteFile(filepath.Join(e.Root, "proc/cpuinfo"), []byte("Features\t: fp asimd evtstrm crc32 cpuid\n"), 0o644)
	// Raspberry Pi OS switches the memory controller off.
	os.WriteFile(filepath.Join(e.Root, "sys/fs/cgroup/cgroup.controllers"), []byte("cpuset cpu io pids\n"), 0o644)
	e.Run = func(string, ...string) string { return "QEMU emulator version 6.2.0 (Debian 1:6.2)" }
	rs := Run(e)
	bad := msgs(rs, Bad)
	for _, want := range []string{"/dev/kvm is missing Use a 64-bit kernel", "limit each VM: memory Add cgroup_enable=memory", "QEMU 6.2 is too old", "Install QEMU 7.1 or newer"} {
		if !strings.Contains(bad, want) {
			t.Errorf("missing %q in:\n%s", want, bad)
		}
	}
	if w := msgs(rs, Warn); !strings.Contains(w, "no AES instructions") {
		t.Errorf("missing the AES warning in:\n%s", w)
	}
	os.Remove(filepath.Join(e.Root, "tools/qemu-system-aarch64"))
	e.PackageManager = "apt"
	if bad := msgs(Run(e), Bad); !strings.Contains(bad, "qemu-system-aarch64 is not installed Install the package: qemu-system-arm") {
		t.Errorf("wrong package:\n%s", bad)
	}
}

func TestOtherArchitecture(t *testing.T) {
	e := fakeHost(t)
	e.Arch = "riscv64"
	if bad := msgs(Run(e), Bad); !strings.Contains(bad, "Its architecture is riscv64") {
		t.Errorf("riscv64 is accepted:\n%s", bad)
	}
}

func TestCgroupControllers(t *testing.T) {
	e := fakeHost(t)
	dir := filepath.Join(e.Root, "sys/fs/cgroup/system.slice/scuro-helper.service")
	os.MkdirAll(dir, 0o755)
	os.WriteFile(filepath.Join(dir, "cgroup.controllers"), []byte("cpuset cpu io memory pids\n"), 0o644)
	if rs := Run(e); Worst(rs) != OK {
		t.Errorf("unexpected finding:\n%s", msgs(rs, Bad))
	}
	os.WriteFile(filepath.Join(dir, "cgroup.controllers"), []byte("memory pids\n"), 0o644)
	if bad := msgs(Run(e), Bad); !strings.Contains(bad, "does not give the scuro-helper service") || !strings.Contains(bad, ": cpu See") {
		t.Errorf("missing the service in:\n%s", bad)
	}
	os.WriteFile(filepath.Join(e.Root, "sys/fs/cgroup/cgroup.controllers"), []byte("memory cpu\n"), 0o644)
	if bad := msgs(Run(e), Bad); !strings.Contains(bad, "limit each VM: pids Use a kernel") || strings.Contains(bad, "cmdline.txt") {
		t.Errorf("a kernel without pids:\n%s", bad)
	}
}
