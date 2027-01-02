package importvm

import (
	"path/filepath"
	"testing"
)

// A description comes from another computer. Whatever it says, the sizes that it
// gives are usable, and so is the disk that the import chooses.
func FuzzDescription(f *testing.F) {
	f.Add(`<domain><name>a</name><memory unit='KiB'>4194304</memory><vcpu current='2'>4</vcpu><devices><disk type='file' device='disk'><driver type='qcow2'/><source file='/a.qcow2'/><target dev='vda' bus='virtio'/><boot order='1'/></disk><disk device='cdrom'/><interface type='network'/></devices></domain>`)
	f.Add(`<domain><memory unit="EiB">9223372036854775807</memory><devices><disk><source dev="/dev/sda"/></disk></devices></domain>`)
	f.Add(`qemu-system-x86_64 -m 4G -smp 4,cores=2 -drive file=a.qcow2,if=none,id=d,format=qcow2 -device virtio-blk-pci,drive=d,bootindex=0 -cdrom b.iso`)
	f.Add("qemu-system-x86_64 -m 9223372036854775807T \\\n -hda 'a b' -hdb \"c\\\"d\" # note")
	f.Add(`-m size=1,slots=2 -smp cpus=3 -drive file=x,bootindex=9223372036854775807`)
	f.Fuzz(func(t *testing.T, text string) {
		check := func(s *Source, err error) {
			if err != nil {
				return
			}
			if s.MemoryMiB < 0 || s.VCPUs < 0 {
				t.Fatalf("%d MiB and %d CPUs", s.MemoryMiB, s.VCPUs)
			}
			for _, d := range s.Disks {
				if d.Boot < 0 || d.Label == "" && d.Path == "" {
					t.Fatalf("disk %+v", d)
				}
			}
			if err := s.ChooseDisk(""); err == nil && s.Why == "" {
				t.Fatalf("no reason for the disk %q", s.Disk)
			}
			named := filepath.Join(t.TempDir(), "named")
			if err := s.ChooseDisk(named); err != nil || s.Disk != named {
				t.Fatalf("the named disk is %q (%v)", s.Disk, err)
			}
		}
		check(ParseLibvirt([]byte(text)))
		if args, err := SplitCommand(text); err == nil {
			check(ParseQEMU(args))
		}
	})
}
