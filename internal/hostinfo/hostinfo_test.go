package hostinfo

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func put(t *testing.T, root, name, text string) {
	t.Helper()
	p := filepath.Join(root, name)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

func link(t *testing.T, root, name, target string) {
	t.Helper()
	p := filepath.Join(root, name)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, p); err != nil {
		t.Fatal(err)
	}
}

const cpuinfo = `processor	: 0
model name	: Intel(R) Core(TM) i7-10700F CPU @ 2.90GHz
physical id	: 0
core id		: 0
flags		: fpu vmx sse

processor	: 1
model name	: Intel(R) Core(TM) i7-10700F CPU @ 2.90GHz
physical id	: 0
core id		: 0
flags		: fpu vmx sse

processor	: 2
model name	: Intel(R) Core(TM) i7-10700F CPU @ 2.90GHz
physical id	: 0
core id		: 1
flags		: fpu vmx sse
`

func fakeHost(t *testing.T) *Reader {
	root := t.TempDir()
	put(t, root, "proc/cpuinfo", cpuinfo)
	put(t, root, "proc/meminfo", "MemTotal:       65536000 kB\nMemAvailable:   32768000 kB\nSwapTotal: 0 kB\nSwapFree: 0 kB\n")
	put(t, root, "proc/sys/kernel/osrelease", "6.18.60\n")
	put(t, root, "etc/os-release", "NAME=Debian\nPRETTY_NAME=\"Debian GNU/Linux 13 (trixie)\"\n")
	put(t, root, "sys/class/dmi/id/sys_vendor", "To Be Filled By O.E.M.\n")
	put(t, root, "sys/class/dmi/id/product_name", "To Be Filled By O.E.M.\n")
	put(t, root, "sys/class/dmi/id/board_vendor", "ASUSTeK COMPUTER INC.\x1b[31m\n")
	put(t, root, "sys/class/dmi/id/board_name", "PRIME Z490-A\n")
	put(t, root, "sys/devices/system/cpu/cpu0/cpufreq/cpuinfo_max_freq", "4800000\n")
	put(t, root, "dev/kvm", "")
	put(t, root, "sys/kernel/iommu_groups/0/x", "")
	put(t, root, "sys/kernel/iommu_groups/1/x", "")
	// drives
	put(t, root, "sys/block/nvme0n1/size", "1953525168\n")
	put(t, root, "sys/block/nvme0n1/device/model", "Samsung SSD 980 PRO 1TB   \n")
	put(t, root, "sys/block/nvme0n1/queue/rotational", "0\n")
	put(t, root, "sys/block/sda/size", "7814037168\n")
	put(t, root, "sys/block/sda/device/model", "ST4000DM004\n")
	put(t, root, "sys/block/sda/device/vendor", "ATA\n")
	put(t, root, "sys/block/sda/queue/rotational", "1\n")
	put(t, root, "sys/block/loop0/size", "100\n")
	put(t, root, "sys/devices/virtual/block/zzvirt/size", "100\n")
	link(t, root, "sys/block/zzvirt", "../devices/virtual/block/zzvirt")
	// GPU
	put(t, root, "sys/bus/pci/devices/0000:01:00.0/class", "0x030000\n")
	put(t, root, "sys/bus/pci/devices/0000:01:00.0/vendor", "0x10de\n")
	put(t, root, "sys/bus/pci/devices/0000:01:00.0/device", "0x2484\n")
	put(t, root, "sys/bus/pci/devices/0000:01:00.0/current_link_speed", "16.0 GT/s PCIe\n")
	put(t, root, "sys/bus/pci/devices/0000:01:00.0/current_link_width", "16\n")
	put(t, root, "sys/bus/pci/devices/0000:01:00.0/max_link_speed", "16.0 GT/s PCIe\n")
	put(t, root, "sys/bus/pci/devices/0000:01:00.0/max_link_width", "16\n")
	link(t, root, "sys/bus/pci/devices/0000:01:00.0/driver", "../../../../bus/pci/drivers/vfio-pci")
	put(t, root, "sys/bus/pci/devices/0000:01:00.1/class", "0x040300\n")
	put(t, root, "usr/share/hwdata/pci.ids", "# list\n1002  Advanced Micro Devices, Inc. [AMD/ATI]\n\t1234  Other\n10de  NVIDIA Corporation\n\t1234  Wrong\n\t2484  GA104 [GeForce RTX 3070]\n\t\t10de 1234  Sub\n10ec  Realtek\n\t2484  Not this\n")
	// network
	put(t, root, "sys/class/net/lo/operstate", "unknown\n")
	put(t, root, "sys/class/net/enp3s0/device/x", "")
	link(t, root, "sys/class/net/enp3s0/device/driver", "../../../../bus/pci/drivers/r8169")
	put(t, root, "sys/class/net/enp3s0/operstate", "up\n")
	put(t, root, "sys/class/net/enp3s0/speed", "1000\n")
	put(t, root, "sys/class/net/br0/operstate", "up\n")
	put(t, root, "proc/stat", "cpu  100 0 100 800 0 0 0 0 0 0\ncpu0 1 1 1 1\n")
	put(t, root, "proc/loadavg", "0.52 0.40 0.30 1/200 999\n")
	put(t, root, "proc/uptime", "3600.55 7000.00\n")
	put(t, root, "sys/class/hwmon/hwmon1/name", "coretemp\n")
	put(t, root, "sys/class/hwmon/hwmon1/temp1_input", "47000\n")
	return New(root)
}

func TestStatic(t *testing.T) {
	s := fakeHost(t).Static()
	if s.CPU.Model != "Intel Core i7-10700F @ 2.90GHz" || s.CPU.Threads != 3 || s.CPU.Cores != 2 || s.CPU.Sockets != 1 || s.CPU.MaxMHz != 4800 {
		t.Errorf("cpu = %+v", s.CPU)
	}
	if s.Virt.Extension != "VT-x" || !s.Virt.KVM || s.Virt.IOMMUGroups != 2 || s.Virt.Confidential != "" || s.Virt.TPM {
		t.Errorf("virt = %+v", s.Virt)
	}
	if s.MemKiB != 65536000 || s.Kernel != "6.18.60" || s.OS != "Debian GNU/Linux 13 (trixie)" {
		t.Errorf("static = %+v", s)
	}
	if s.Machine != "ASUSTeK COMPUTER INC. [31m PRIME Z490-A" {
		t.Errorf("machine = %q", s.Machine)
	}
	if len(s.Drives) != 2 {
		t.Fatalf("drives = %+v", s.Drives)
	}
	if d := s.Drives[0]; d.Name != "nvme0n1" || d.Kind != "NVMe" || d.Model != "Samsung SSD 980 PRO 1TB" || d.Bytes != 1953525168*512 {
		t.Errorf("nvme = %+v", d)
	}
	if d := s.Drives[1]; d.Kind != "HDD" || d.Model != "ATA ST4000DM004" {
		t.Errorf("hdd = %+v", d)
	}
}

func TestDevices(t *testing.T) {
	gpus, links := fakeHost(t).Devices()
	if len(gpus) != 1 {
		t.Fatalf("gpus = %+v", gpus)
	}
	g := gpus[0]
	if g.Name != "NVIDIA GeForce RTX 3070" || g.ID != "10de:2484" || g.Driver != "vfio-pci" || g.Link != "PCIe 4.0 x16" || g.TempC != -1 {
		t.Errorf("gpu = %+v", g)
	}
	if len(links) != 1 || links[0].Name != "enp3s0" || !links[0].Up || links[0].Mbps != 1000 || links[0].Driver != "r8169" || links[0].Kind != "Ethernet" {
		t.Errorf("links = %+v", links)
	}
}

func TestSample(t *testing.T) {
	r := fakeHost(t)
	u := r.Sample()
	if u.CPU < 0 || u.CPU > 100 {
		t.Errorf("first sample cpu = %d", u.CPU)
	}
	put(t, r.root, "proc/stat", "cpu  200 0 200 1600 0 0 0 0 0 0\n")
	u = r.Sample()
	if u.CPU != 20 {
		t.Errorf("cpu = %d, want 20", u.CPU)
	}
	if u.Load[0] != 0.52 || u.UptimeSec != 3600 || u.MemTotalKiB != 65536000 || u.MemAvailKiB != 32768000 || u.TempC != 47 {
		t.Errorf("usage = %+v", u)
	}
}

func TestProcs(t *testing.T) {
	r := fakeHost(t)
	put(t, r.root, "proc/42/stat", "42 (qemu-system-x86) S 1 1 1 0 -1 0 0 0 0 0 100 50 0 0 20 0 1 0 1 1 1")
	put(t, r.root, "proc/42/status", "Name:\tqemu\nVmRSS:\t  2048000 kB\n")
	put(t, r.root, "proc/42/cmdline", "qemu\x00-smp\x004\x00-m\x002048M\x00-nodefaults\x00")
	got := r.Procs([]int{42, 43, 0})
	p, ok := got[42]
	if !ok || len(got) != 1 {
		t.Fatalf("procs = %+v", got)
	}
	if p.VCPUs != 4 || p.MemMiB != 2048 || p.RSSKiB != 2048000 || p.CPU != -1 {
		t.Errorf("proc = %+v", p)
	}
	put(t, r.root, "proc/42/stat", "42 (qemu-system-x86) S 1 1 1 0 -1 0 0 0 0 0 1000 500 0 0 20 0 1 0 1 1 1")
	r.prevProc[42] = procMark{ticks: 150, at: r.prevProc[42].at.Add(-10e9)}
	if p := r.Procs([]int{42})[42]; p.CPU < 100 || p.CPU > 1500 {
		t.Errorf("cpu = %d", p.CPU)
	}
}

func TestQemuSize(t *testing.T) {
	for _, c := range []struct {
		in   string
		v, m int
	}{
		{"-smp\x002,sockets=1\x00-m\x001G", 2, 1024},
		{"-m\x00512\x00-smp\x008", 8, 512},
		{"nothing", 0, 0},
	} {
		if v, m := qemuSize(c.in); v != c.v || m != c.m {
			t.Errorf("qemuSize(%q) = %d,%d", c.in, v, m)
		}
	}
}

func TestMissingTree(t *testing.T) {
	r := New(t.TempDir())
	s := r.Static()
	if s.CPU.Threads != 0 || len(s.Drives) != 0 {
		t.Errorf("empty tree: %+v", s)
	}
	g, l := r.Devices()
	if len(g) != 0 || len(l) != 0 {
		t.Error("devices from nothing")
	}
	if u := r.Sample(); u.CPU != -1 && u.CPU != 0 {
		t.Errorf("cpu = %d", u.CPU)
	}
}

// The part of /proc/cpuinfo that a Raspberry Pi 5 shows for each core.
const piCore = `processor	: %d
BogoMIPS	: 108.00
Features	: fp asimd evtstrm aes pmull sha1 sha2 crc32 atomics fphp asimdhp cpuid asimdrdm lrcpc dcpop asimddp
CPU implementer	: 0x41
CPU architecture: 8
CPU variant	: 0x4
CPU part	: %s
CPU revision	: 1

`

func TestStaticARM(t *testing.T) {
	root := t.TempDir()
	var info string
	for i := range 4 {
		info += fmt.Sprintf(piCore, i, "0xd0b")
	}
	put(t, root, "proc/cpuinfo", info+"Revision	: d04170\nModel		: Raspberry Pi 5 Model B Rev 1.0\n")
	put(t, root, "sys/devices/system/cpu/cpu0/cpufreq/cpuinfo_max_freq", "2400000\n")
	put(t, root, "sys/firmware/devicetree/base/model", "Raspberry Pi 5 Model B Rev 1.0\x00")
	put(t, root, "dev/kvm", "")
	s := New(root).Static()
	if want := (CPU{Model: "ARM Cortex-A76", Sockets: 1, Cores: 4, Threads: 4, MaxMHz: 2400}); s.CPU != want {
		t.Errorf("cpu = %+v, want %+v", s.CPU, want)
	}
	if !s.Virt.KVM || s.Virt.Extension != "EL2" {
		t.Errorf("virt = %+v", s.Virt)
	}
	if s.Machine != "Raspberry Pi 5 Model B Rev 1.0" {
		t.Errorf("machine = %q", s.Machine)
	}

	// Two kinds of cores, and a core of another company.
	c, _ := parseCPUInfo(fmt.Sprintf(piCore, 0, "0xd05")+fmt.Sprintf(piCore, 1, "0xd0b")+fmt.Sprintf(piCore, 2, "0xd0b"), nil)
	if c.Model != "ARM Cortex-A55, ARM Cortex-A76" || c.Threads != 3 {
		t.Errorf("two kinds: %+v", c)
	}
	c, _ = parseCPUInfo("processor	: 0\nCPU implementer	: 0xc0\nCPU part	: 0xac3\n", nil)
	if c.Model != "ARM core 0xc0 0xac3" {
		t.Errorf("unknown core: %+v", c)
	}
}
