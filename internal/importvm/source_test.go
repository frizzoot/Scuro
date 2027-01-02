package importvm

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

const libvirtXML = `<domain type='kvm'>
  <name>Web Server</name>
  <memory unit='GiB'>4</memory>
  <currentMemory unit='KiB'>2097152</currentMemory>
  <vcpu placement='static'>4</vcpu>
  <os firmware='efi'><type arch='x86_64' machine='q35'>hvm</type></os>
  <devices>
    <disk type='file' device='disk'>
      <driver name='qemu' type='qcow2'/>
      <source file='/var/lib/libvirt/images/web.qcow2'/>
      <target dev='vda' bus='virtio'/>
    </disk>
    <disk type='file' device='disk'>
      <driver name='qemu' type='raw'/>
      <source file='/data/extra.img'/>
      <target dev='vdb' bus='virtio'/>
    </disk>
    <disk type='file' device='cdrom'><source file='/iso/x.iso'/><target dev='sda' bus='sata'/></disk>
    <interface type='network'><source network='default'/></interface>
    <hostdev mode='subsystem' type='pci'/>
    <tpm model='tpm-crb'/>
  </devices>
</domain>`

func TestParseLibvirt(t *testing.T) {
	s, err := ParseLibvirt([]byte(libvirtXML))
	if err != nil {
		t.Fatal(err)
	}
	if s.Name != "Web Server" || s.VCPUs != 4 || s.MemoryMiB != 2048 || s.Firmware != "uefi" || len(s.Disks) != 2 {
		t.Errorf("got %+v", s)
	}
	// Two disks and no boot order: the user names the boot disk.
	if err := s.ChooseDisk(""); err == nil || !strings.Contains(err.Error(), "no boot order") {
		t.Errorf("two disks without a boot order: %v", err)
	}
	if err := s.ChooseDisk("/var/lib/libvirt/images/web.qcow2"); err != nil ||
		s.Disk != "/var/lib/libvirt/images/web.qcow2" || s.Format != "qcow2" || s.Bus != "virtio" {
		t.Errorf("named disk: %+v %v", s, err)
	}
	joined := strings.Join(s.Notes, "\n")
	for _, want := range []string{"cdrom", "disk vdb (/data/extra.img) not imported", "network interface", "host device", "TPM", "maximum memory 4096 MiB"} {
		if !strings.Contains(joined, want) {
			t.Errorf("no note about %q in:\n%s", want, joined)
		}
	}
	for name, bad := range map[string]string{
		"not xml":      `hello`,
		"other root":   `<network/>`,
		"no disk":      `<domain><name>x</name></domain>`,
		"kernel boot":  `<domain><os><kernel>/vmlinuz</kernel></os><devices><disk type='file'><source file='/d'/></disk></devices></domain>`,
		"bad memory":   `<domain><memory unit='parsecs'>4</memory><devices><disk type='file'><source file='/d'/></disk></devices></domain>`,
		"bad vcpu":     `<domain><vcpu>many</vcpu><devices><disk type='file'><source file='/d'/></disk></devices></domain>`,
		"only network": `<domain><devices><disk type='network'><source protocol='rbd' name='a/b'/></disk></devices></domain>`,
	} {
		if _, err := ParseLibvirt([]byte(bad)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	b, err := ParseLibvirt([]byte(`<domain><name>old</name><devices><disk type='block' device='disk'><source dev='/dev/vg/old'/><target dev='sda' bus='scsi'/></disk></devices></domain>`))
	if err == nil {
		err = b.ChooseDisk("")
	}
	if err != nil || b.Disk != "/dev/vg/old" || b.Format != "raw" || b.Bus != "sata" || b.Firmware != "bios" {
		t.Errorf("block disk: %+v %v", b, err)
	}
}

// The review's migration case: the data disk is listed first with boot
// order 2, the system disk second with boot order 1, and the VM runs with
// less memory and fewer vCPUs than its maximums.
const libvirtBootOrder = `<domain type='kvm'>
  <name>files</name>
  <memory unit='GiB'>8</memory>
  <currentMemory unit='GiB'>2</currentMemory>
  <vcpu placement='static' current='2'>8</vcpu>
  <os firmware='efi'/>
  <devices>
    <disk type='file' device='disk'>
      <driver name='qemu' type='raw'/>
      <source file='/vm/data.raw'/>
      <target dev='vda' bus='virtio'/>
      <boot order='2'/>
    </disk>
    <disk type='file' device='disk'>
      <driver name='qemu' type='raw'/>
      <source file='/vm/system.raw'/>
      <target dev='sda' bus='sata'/>
      <boot order='1'/>
    </disk>
  </devices>
</domain>`

func TestChooseDiskFollowsBootOrder(t *testing.T) {
	for _, named := range []string{"", "/vm/system.raw"} {
		s, err := ParseLibvirt([]byte(libvirtBootOrder))
		if err != nil {
			t.Fatal(err)
		}
		if err := s.ChooseDisk(named); err != nil {
			t.Fatal(err)
		}
		if s.Disk != "/vm/system.raw" || s.Bus != "sata" || s.Format != "raw" || s.MemoryMiB != 2048 || s.VCPUs != 2 {
			t.Errorf("named %q: %+v", named, s)
		}
		joined := strings.Join(s.Notes, "\n")
		if strings.Count(joined, ") not imported") != 1 || !strings.Contains(joined, "disk vda (/vm/data.raw) not imported") ||
			!strings.Contains(joined, "maximum memory 8192 MiB") || !strings.Contains(joined, "maximum of 8 vCPUs") {
			t.Errorf("named %q notes:\n%s", named, joined)
		}
	}
	// A file the description does not list keeps nothing of its records.
	s, err := ParseLibvirt([]byte(libvirtBootOrder))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.ChooseDisk("/elsewhere/copy.img"); err != nil || s.Disk != "/elsewhere/copy.img" || s.Bus != "" || s.Format != "" {
		t.Errorf("unlisted disk: %+v %v", s, err)
	}
	if joined := strings.Join(s.Notes, "\n"); strings.Count(joined, ") not imported") != 2 || !strings.Contains(joined, "bus is not known") {
		t.Errorf("unlisted disk notes:\n%s", joined)
	}
	// QEMU bootindex picks the disk the same way.
	w, _ := SplitCommand("-drive file=/vm/data.raw,if=none,id=d1 -device virtio-blk-pci,drive=d1,bootindex=1 -drive file=/vm/system.raw,if=none,id=d0 -device ide-hd,drive=d0,bootindex=0")
	q, err := ParseQEMU(w)
	if err == nil {
		err = q.ChooseDisk("")
	}
	if err != nil || q.Disk != "/vm/system.raw" || q.Bus != "sata" {
		t.Errorf("bootindex: %+v %v", q, err)
	}
}

func TestSplitCommand(t *testing.T) {
	got, err := SplitCommand("qemu-system-x86_64 \\\n  -name 'my vm' -drive \"file=/a b/c.img,if=virtio\" -m 4G # comment\n -append x\\ y")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"qemu-system-x86_64", "-name", "my vm", "-drive", "file=/a b/c.img,if=virtio", "-m", "4G", "-append", "x y"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %q", got)
	}
	// Nothing is expanded or run.
	got, _ = SplitCommand("-name $HOME `id` $(id)")
	if !reflect.DeepEqual(got, []string{"-name", "$HOME", "`id`", "$(id)"}) {
		t.Errorf("expanded: %q", got)
	}
	if _, err := SplitCommand("-name 'oops"); err == nil {
		t.Error("unterminated quote accepted")
	}
}

func TestParseQEMU(t *testing.T) {
	words, _ := SplitCommand(`qemu-system-x86_64 -enable-kvm -machine q35,accel=kvm -cpu host -smp 4,sockets=1,cores=4
  -m 8G -name guest=db,debug-threads=on -display none -nographic
  -drive if=pflash,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE.fd
  -drive file=/vm/db.qcow2,format=qcow2,if=none,id=d0
  -device nvme,drive=d0,serial=x
  -drive file=/vm/data.raw,format=raw,if=virtio
  -cdrom /iso/install.iso
  -netdev user,id=n0 -device virtio-net-pci,netdev=n0
  -device vfio-pci,host=0000:01:00.0`)
	s, err := ParseQEMU(words)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.ChooseDisk(""); err == nil {
		t.Errorf("two drives without a bootindex: %+v", s)
	}
	if err := s.ChooseDisk("/vm/db.qcow2"); err != nil || s.Name != "db" || s.VCPUs != 4 || s.MemoryMiB != 8192 || s.Firmware != "uefi" ||
		s.Disk != "/vm/db.qcow2" || s.Format != "qcow2" || s.Bus != "nvme" {
		t.Errorf("got %+v %v", s, err)
	}
	joined := strings.Join(s.Notes, "\n")
	for _, want := range []string{"CD-ROM", "disk drive 2 (/vm/data.raw) not imported", "network", "host device"} {
		if !strings.Contains(joined, want) {
			t.Errorf("no note about %q in:\n%s", want, joined)
		}
	}

	w, _ := SplitCommand("kvm -m size=512M -hda /old/disk.img -boot c")
	s, err = ParseQEMU(w)
	if err == nil {
		err = s.ChooseDisk("")
	}
	if err != nil || s.MemoryMiB != 512 || s.Disk != "/old/disk.img" || s.Bus != "sata" || s.Firmware != "bios" {
		t.Errorf("hda: %+v %v", s, err)
	}
	// Without the program name.
	w, _ = SplitCommand("-m 1024 -drive file=/x.img,if=virtio")
	if s, err := ParseQEMU(w); err != nil || s.ChooseDisk("") != nil || s.Disk != "/x.img" || s.Bus != "virtio" || s.MemoryMiB != 1024 {
		t.Errorf("no program name: %+v %v", s, err)
	}
	for name, cmd := range map[string]string{
		"direct kernel": "-kernel /vmlinuz -drive file=/d.img",
		"no disk":       "-m 1G",
		"missing value": "-drive file=/d.img -m",
		"bad memory":    "-m lots -drive file=/d.img",
		"bad cpus":      "-smp 0 -drive file=/d.img",
	} {
		w, _ := SplitCommand(cmd)
		if _, err := ParseQEMU(w); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestQemuSize(t *testing.T) {
	for in, want := range map[string]int{"4096": 4096, "4G": 4096, "512M": 512, "1T": 1 << 20, "2g": 2048} {
		if got, err := qemuSizeMiB(in); err != nil || got != want {
			t.Errorf("%s = %d, %v; want %d", in, got, err, want)
		}
	}
	for _, in := range []string{"", "G", "-1", "12Q", "99999999999999999999"} {
		if _, err := qemuSizeMiB(in); err == nil {
			t.Errorf("%q accepted", in)
		}
	}
}

func TestSniffFormat(t *testing.T) {
	dir := t.TempDir()
	for name, c := range map[string]struct {
		head string
		want string
	}{
		"q":     {"QFI\xfb\x00\x00\x00\x03", FormatQCOW2},
		"v":     {"KDMV\x01", FormatVMDK},
		"vd":    {"# Disk DescriptorFile\nversion=1", FormatVMDK},
		"x":     {"vhdxfile", FormatVHDX},
		"vdi":   {"<<< Oracle VM VirtualBox Disk Image >>>\n", FormatVDI},
		"raw":   {"\xeb\x63\x90MSDOS", FormatRaw},
		"empty": {"", FormatRaw},
	} {
		p := filepath.Join(dir, name)
		os.WriteFile(p, []byte(c.head), 0o644)
		if got, err := SniffFormat(p); err != nil || got != c.want {
			t.Errorf("%s: %q, %v; want %q", name, got, err, c.want)
		}
	}
	if _, err := SniffFormat(filepath.Join(dir, "missing")); err == nil {
		t.Error("missing file accepted")
	}
}
