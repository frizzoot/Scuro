// Package importvm reads what an existing, non-Scuro QEMU VM looked like (a
// libvirt domain XML, a QEMU command line or just a disk file) and boils it
// down to what Scuro needs to run the same OS: the boot disk, its firmware and
// bus, and the CPU and memory sizes. Everything else in the source is listed
// as a note and not carried over, so nothing a Scuro VM would otherwise refuse
// (a NIC, a host share, a USB device) slips in through an import.
//
// The parsers only read text. Nothing here opens the disk except SniffFormat
// (its first bytes) and Probe, and nothing runs a program.
package importvm

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
)

// Source is what an import learns from a VM's description.
type Source struct {
	Name      string
	VCPUs     int
	MemoryMiB int
	// Disks are the hard disks the source describes, in its order. Their
	// paths are as the source writes them until the caller makes them
	// absolute. ChooseDisk picks the boot disk from them.
	Disks []Disk
	// Disk is the chosen boot disk, and Format its image format ("raw",
	// "qcow2"...) when the source says (else SniffFormat). Empty until
	// ChooseDisk.
	Disk   string
	Format string
	// Bus is "virtio", "sata" or "nvme"; "" when the source does not say.
	Bus string
	// Why says how the boot disk was chosen ("boot order 1", "the only
	// disk", "named on the command line").
	Why string
	// Firmware is "uefi" when the source boots with UEFI firmware, "bios"
	// when it clearly does not, "" when unknown.
	Firmware string
	// Notes lists what the source has that a Scuro VM does not carry over.
	Notes []string
}

// Disk is one hard disk of a source, with the attributes the source gives
// it. An import uses one disk record whole: its path, format and bus belong
// together.
type Disk struct {
	// Label names the disk as the source does: the target device ("vda")
	// for libvirt, the drive id or option for QEMU.
	Label  string
	Path   string
	Format string
	Bus    string
	// Boot is the disk's boot order (libvirt <boot order>, QEMU bootindex).
	// 0: the source gives none.
	Boot    int
	Backing bool
}

func (s *Source) note(format string, a ...any) { s.Notes = append(s.Notes, fmt.Sprintf(format, a...)) }

// ChooseDisk selects the boot disk and fills Disk, Format, Bus and Why. It
// adds a note for every other disk, which is not imported.
//
// named, when not empty, is a disk file the user named. If it is one of the
// source's disks (same path or same file), that record is used whole. If it
// is not, the source says nothing about it: Format and Bus stay empty, and
// every disk of the source is noted as not imported.
//
// Without named, the disk with the lowest boot order is chosen, or the only
// disk. Several disks and no boot order is an error: the source does not
// say which one starts the system.
func (s *Source) ChooseDisk(named string) error {
	pick := -1
	switch {
	case named != "":
		for i, d := range s.Disks {
			if sameDiskFile(d.Path, named) {
				pick = i
				s.Why = "named on the command line"
				break
			}
		}
		if pick < 0 {
			s.Disk, s.Format, s.Bus = named, "", ""
			s.Why = "named on the command line"
			s.note("the description does not list %s, so its bus is not known. The import uses -bus, else virtio", named)
		}
	case len(s.Disks) == 0:
		return errors.New("the description has no disk to import")
	case len(s.Disks) == 1:
		pick = 0
		s.Why = "the only disk"
	default:
		for i, d := range s.Disks {
			if d.Boot > 0 && (pick < 0 || d.Boot < s.Disks[pick].Boot) {
				pick = i
			}
		}
		if pick < 0 {
			var names []string
			for _, d := range s.Disks {
				names = append(names, fmt.Sprintf("%s (%s)", d.Label, d.Path))
			}
			return fmt.Errorf("the description lists %d disks and no boot order: %s. Name the boot disk file after the other arguments", len(s.Disks), strings.Join(names, ", "))
		}
		s.Why = fmt.Sprintf("boot order %d", s.Disks[pick].Boot)
	}
	if pick >= 0 {
		d := s.Disks[pick]
		s.Disk, s.Format, s.Bus = d.Path, d.Format, d.Bus
		s.Why = d.Label + ", " + s.Why
		if d.Backing {
			s.note("disk %s names a backing file. The import stops if the disk still depends on it", d.Label)
		}
	}
	for i, d := range s.Disks {
		if i != pick {
			s.note("disk %s (%s) not imported. Scuro boots one disk per imported image", d.Label, d.Path)
		}
	}
	return nil
}

// sameDiskFile reports whether two paths name the same disk file.
func sameDiskFile(a, b string) bool {
	if a == b {
		return true
	}
	sa, err := os.Stat(a)
	if err != nil {
		return false
	}
	sb, err := os.Stat(b)
	return err == nil && os.SameFile(sa, sb)
}

// maxDescription bounds a description file (XML or command line).
const maxDescription = 1 << 20

// ReadDescription reads a small text file, with a size limit.
func ReadDescription(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxDescription+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxDescription {
		return nil, fmt.Errorf("%s is larger than %d bytes, so it is not a VM description", path, maxDescription)
	}
	return b, nil
}

// ---- libvirt ----

type lvMemory struct {
	Unit  string `xml:"unit,attr"`
	Value string `xml:",chardata"`
}

type lvDisk struct {
	Type   string `xml:"type,attr"`
	Device string `xml:"device,attr"`
	Driver struct {
		Type string `xml:"type,attr"`
	} `xml:"driver"`
	Source struct {
		File     string `xml:"file,attr"`
		Dev      string `xml:"dev,attr"`
		Protocol string `xml:"protocol,attr"`
		Name     string `xml:"name,attr"`
	} `xml:"source"`
	Target struct {
		Dev string `xml:"dev,attr"`
		Bus string `xml:"bus,attr"`
	} `xml:"target"`
	Boot *struct {
		Order string `xml:"order,attr"`
	} `xml:"boot"`
	Backing *struct{} `xml:"backingStore>source"`
}

type lvDomain struct {
	XMLName       xml.Name `xml:"domain"`
	Name          string   `xml:"name"`
	Memory        lvMemory `xml:"memory"`
	CurrentMemory lvMemory `xml:"currentMemory"`
	VCPU          struct {
		Current string `xml:"current,attr"`
		Value   string `xml:",chardata"`
	} `xml:"vcpu"`
	OS struct {
		Firmware string `xml:"firmware,attr"`
		Loader   *struct {
			Type string `xml:"type,attr"`
		} `xml:"loader"`
		Kernel string `xml:"kernel"`
		Initrd string `xml:"initrd"`
	} `xml:"os"`
	Devices struct {
		Disks      []lvDisk `xml:"disk"`
		Interfaces []struct {
			Type string `xml:"type,attr"`
		} `xml:"interface"`
		Hostdevs []struct {
			Type string `xml:"type,attr"`
		} `xml:"hostdev"`
		TPMs        []struct{} `xml:"tpm"`
		Filesystems []struct{} `xml:"filesystem"`
	} `xml:"devices"`
}

// ParseLibvirt reads a libvirt domain XML (virsh dumpxml NAME).
func ParseLibvirt(data []byte) (*Source, error) {
	var d lvDomain
	dec := xml.NewDecoder(bytes.NewReader(data))
	// Reject external entities and the like: this is plain XML from a file the
	// user chose, but there is no reason to be lenient.
	dec.Strict = true
	if err := dec.Decode(&d); err != nil {
		return nil, fmt.Errorf("not a libvirt domain description: %w", err)
	}
	if d.XMLName.Local != "domain" {
		return nil, errors.New("not a libvirt domain description (no <domain> element)")
	}
	s := &Source{Name: strings.TrimSpace(d.Name)}
	// A Scuro VM has fixed sizes. The import takes the sizes the VM runs
	// with (currentMemory, vcpu current), not the maximums it may grow to.
	var maxMiB int
	for _, m := range []lvMemory{d.Memory, d.CurrentMemory} {
		if strings.TrimSpace(m.Value) == "" {
			continue
		}
		mib, err := memoryMiB(m.Value, m.Unit)
		if err != nil {
			return nil, fmt.Errorf("memory: %w", err)
		}
		maxMiB = max(maxMiB, s.MemoryMiB)
		s.MemoryMiB = mib
	}
	if maxMiB > s.MemoryMiB {
		s.note("maximum memory %d MiB not carried over. The import uses the current size, %d MiB", maxMiB, s.MemoryMiB)
	}
	maxCPUs := 0
	for _, v := range []string{d.VCPU.Value, d.VCPU.Current} {
		if v = strings.TrimSpace(v); v == "" {
			continue
		}
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			return nil, fmt.Errorf("vcpu: %q is not a number", v)
		}
		maxCPUs = max(maxCPUs, s.VCPUs)
		s.VCPUs = n
	}
	if maxCPUs > s.VCPUs {
		s.note("maximum of %d vCPUs not carried over. The import uses the current count, %d", maxCPUs, s.VCPUs)
	}
	if d.OS.Kernel != "" || d.OS.Initrd != "" {
		return nil, errors.New("this VM boots a kernel directly (<kernel>/<initrd>) instead of from its disk. Scuro boots imported VMs from the disk only")
	}
	switch {
	case d.OS.Firmware == "efi", d.OS.Loader != nil:
		s.Firmware = "uefi"
	default:
		s.Firmware = "bios"
	}
	for _, dk := range d.Devices.Disks {
		if dk.Device != "" && dk.Device != "disk" {
			s.note("%s %s not carried over", dk.Device, dk.Target.Dev)
			continue
		}
		path := dk.Source.File
		if dk.Type == "block" {
			path = dk.Source.Dev
		}
		if path == "" {
			if dk.Source.Protocol != "" || dk.Type == "network" {
				s.note("network disk %s (%s) not imported: copy it to a file first", dk.Target.Dev, dk.Source.Protocol)
			} else {
				s.note("disk %s has no file", dk.Target.Dev)
			}
			continue
		}
		disk := Disk{Label: dk.Target.Dev, Path: path, Format: dk.Driver.Type, Bus: busFromLibvirt(dk.Target.Bus), Backing: dk.Backing != nil}
		if disk.Label == "" {
			disk.Label = fmt.Sprintf("disk %d", len(s.Disks)+1)
		}
		if dk.Type == "block" && disk.Format == "" {
			disk.Format = "raw"
		}
		if dk.Boot != nil {
			n, err := strconv.Atoi(strings.TrimSpace(dk.Boot.Order))
			if err != nil || n < 1 {
				return nil, fmt.Errorf("disk %s: boot order %q is not a number", disk.Label, dk.Boot.Order)
			}
			disk.Boot = n
		}
		s.Disks = append(s.Disks, disk)
	}
	if len(s.Disks) == 0 {
		return nil, errors.New("the description has no disk to import")
	}
	if n := len(d.Devices.Interfaces); n > 0 {
		s.note("%d network %s not carried over: a Scuro VM has no NIC", n, map[bool]string{true: "interface", false: "interfaces"}[n == 1])
	}
	for _, h := range d.Devices.Hostdevs {
		s.note("host device (%s) not carried over: pass a GPU through with gpu.devices in the policy", h.Type)
	}
	if len(d.Devices.TPMs) > 0 {
		s.note("the TPM and its state are not carried over: set boot.tpm to \"required\" in the policy for a new, empty one")
	}
	if len(d.Devices.Filesystems) > 0 {
		s.note("host file sharing not carried over: Scuro VMs never share host folders")
	}
	return s, nil
}

func busFromLibvirt(b string) string {
	switch b {
	case "virtio", "":
		return "virtio"
	case "sata", "scsi", "ide", "sd", "usb":
		return "sata"
	}
	return ""
}

func memoryMiB(value, unit string) (int, error) {
	v, err := strconv.ParseUint(strings.TrimSpace(value), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("%q is not a number", strings.TrimSpace(value))
	}
	var bytesPer uint64
	switch strings.ToLower(unit) {
	case "", "kib", "k":
		bytesPer = 1 << 10
	case "b", "bytes":
		bytesPer = 1
	case "kb":
		bytesPer = 1000
	case "mib", "m":
		bytesPer = 1 << 20
	case "mb":
		bytesPer = 1000 * 1000
	case "gib", "g":
		bytesPer = 1 << 30
	case "gb":
		bytesPer = 1000 * 1000 * 1000
	case "tib", "t":
		bytesPer = 1 << 40
	case "tb":
		bytesPer = 1000 * 1000 * 1000 * 1000
	default:
		return 0, fmt.Errorf("unknown unit %q", unit)
	}
	if v > (1<<62)/bytesPer {
		return 0, errors.New("too large")
	}
	mib := (v*bytesPer + (1<<20 - 1)) >> 20
	if mib > 1<<30 {
		return 0, errors.New("too large")
	}
	return int(mib), nil
}

// ---- QEMU command line ----

// SplitCommand splits a shell-style command line into words: spaces separate
// words, single and double quotes group, a backslash escapes the next
// character, and a backslash at the end of a line continues it. It does not
// expand anything ($VAR, globs, substitutions are left as written), so a
// pasted command is never run or evaluated.
func SplitCommand(s string) ([]string, error) {
	var out []string
	var cur strings.Builder
	inWord := false
	var quote rune
	rs := []rune(s)
	for i := 0; i < len(rs); i++ {
		c := rs[i]
		switch {
		case quote == '\'':
			if c == '\'' {
				quote = 0
			} else {
				cur.WriteRune(c)
			}
		case quote == '"':
			switch {
			case c == '"':
				quote = 0
			case c == '\\' && i+1 < len(rs) && (rs[i+1] == '"' || rs[i+1] == '\\'):
				i++
				cur.WriteRune(rs[i])
			default:
				cur.WriteRune(c)
			}
		case c == '\\':
			if i+1 < len(rs) {
				i++
				if rs[i] == '\n' {
					continue
				}
				if rs[i] == '\r' && i+1 < len(rs) && rs[i+1] == '\n' {
					i++
					continue
				}
				cur.WriteRune(rs[i])
				inWord = true
			}
		case c == '\'' || c == '"':
			quote = c
			inWord = true
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			if inWord {
				out = append(out, cur.String())
				cur.Reset()
				inWord = false
			}
		case c == '#' && !inWord:
			for i < len(rs) && rs[i] != '\n' {
				i++
			}
		default:
			cur.WriteRune(c)
			inWord = true
		}
	}
	if quote != 0 {
		return nil, errors.New("unterminated quote in the command line")
	}
	if inWord {
		out = append(out, cur.String())
	}
	return out, nil
}

type qDrive struct {
	id, file, format, iface, media string
	label                          string // -hda and the like: the option's name
	boot                           int
}

// optionList splits "a=b,c=d,flag" into a map; the leading bare word (the
// device name, or the value of the first key) is returned as first.
func optionList(s string) (first string, kv map[string]string) {
	kv = map[string]string{}
	for i, part := range strings.Split(s, ",") {
		if part == "" {
			continue
		}
		k, v, ok := strings.Cut(part, "=")
		if !ok {
			if i == 0 {
				first = part
			} else {
				kv[part] = ""
			}
			continue
		}
		kv[k] = v
	}
	return first, kv
}

// ParseQEMU reads a QEMU command line (the words after splitting, with or
// without the leading qemu-system-* program name).
func ParseQEMU(args []string) (*Source, error) {
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		args = args[1:] // the program name
	}
	s := &Source{Firmware: "bios"}
	var drives []qDrive
	devBus := map[string]string{} // drive id -> bus of the -device that uses it
	devBoot := map[string]int{}   // drive id -> bootindex of the -device that uses it
	bootIndex := func(v string) (int, error) {
		if v == "" {
			return 0, nil
		}
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			return 0, fmt.Errorf("bootindex %q is not a number", v)
		}
		return n + 1, nil // QEMU counts from 0, Disk.Boot from 1
	}
	var pflash int
	next := func(i *int, opt string) (string, error) {
		if *i+1 >= len(args) {
			return "", fmt.Errorf("%s needs a value", opt)
		}
		*i++
		return args[*i], nil
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if strings.HasPrefix(a, "--") {
			a = a[1:]
		}
		switch a {
		case "-name":
			v, err := next(&i, a)
			if err != nil {
				return nil, err
			}
			first, kv := optionList(v)
			s.Name = first
			if kv["guest"] != "" {
				s.Name = kv["guest"]
			}
		case "-m":
			v, err := next(&i, a)
			if err != nil {
				return nil, err
			}
			first, kv := optionList(v)
			if kv["size"] != "" {
				first = kv["size"]
			}
			mib, err := qemuSizeMiB(first)
			if err != nil {
				return nil, fmt.Errorf("-m %s: %w", v, err)
			}
			s.MemoryMiB = mib
		case "-smp":
			v, err := next(&i, a)
			if err != nil {
				return nil, err
			}
			first, kv := optionList(v)
			if kv["cpus"] != "" {
				first = kv["cpus"]
			}
			if first != "" {
				n, err := strconv.Atoi(first)
				if err != nil || n < 1 {
					return nil, fmt.Errorf("-smp %s: not a CPU count", v)
				}
				s.VCPUs = n
			}
		case "-drive":
			v, err := next(&i, a)
			if err != nil {
				return nil, err
			}
			_, kv := optionList(v)
			d := qDrive{id: kv["id"], file: kv["file"], format: kv["format"], iface: kv["if"], media: kv["media"]}
			if d.boot, err = bootIndex(kv["bootindex"]); err != nil {
				return nil, fmt.Errorf("-drive %s: %w", v, err)
			}
			if d.iface == "pflash" {
				pflash++
				continue
			}
			if d.file == "" {
				continue
			}
			drives = append(drives, d)
		case "-hda", "-hdb", "-hdc", "-hdd":
			v, err := next(&i, a)
			if err != nil {
				return nil, err
			}
			drives = append(drives, qDrive{file: v, iface: "ide", label: a[1:]})
		case "-cdrom":
			v, err := next(&i, a)
			if err != nil {
				return nil, err
			}
			s.note("CD-ROM %s not carried over", v)
		case "-bios":
			v, err := next(&i, a)
			if err != nil {
				return nil, err
			}
			lv := strings.ToLower(v)
			if strings.Contains(lv, "ovmf") || strings.Contains(lv, "edk2") || strings.Contains(lv, "uefi") {
				s.Firmware = "uefi"
			} else {
				s.note("custom BIOS %s not carried over", v)
			}
		case "-pflash":
			if _, err := next(&i, a); err != nil {
				return nil, err
			}
			pflash++
		case "-device":
			v, err := next(&i, a)
			if err != nil {
				return nil, err
			}
			drv, kv := optionList(v)
			if kv["drive"] != "" {
				n, err := bootIndex(kv["bootindex"])
				if err != nil {
					return nil, fmt.Errorf("-device %s: %w", v, err)
				}
				devBoot[kv["drive"]] = n
			}
			switch drv {
			case "virtio-blk-pci", "virtio-blk", "virtio-blk-device":
				devBus[kv["drive"]] = "virtio"
			case "nvme":
				devBus[kv["drive"]] = "nvme"
			case "ide-hd", "scsi-hd", "ide-drive", "usb-storage":
				devBus[kv["drive"]] = "sata"
			case "vfio-pci":
				s.note("host device %s not carried over: pass a GPU through with gpu.devices in the policy", kv["host"])
			case "virtio-net-pci", "e1000", "e1000e", "rtl8139", "virtio-net", "vmxnet3":
				s.note("network device %s not carried over: a Scuro VM has no NIC", drv)
			}
			// Display, input, sound, balloon, rng and the like: nothing to carry over.
		case "-netdev", "-net", "-nic":
			if _, err := next(&i, a); err != nil {
				return nil, err
			}
			s.note("network setup (%s) not carried over: a Scuro VM has no NIC", a)
		case "-kernel", "-initrd", "-append", "-dtb":
			return nil, fmt.Errorf("%s: this VM boots a kernel directly instead of from its disk. Scuro boots imported VMs from the disk only", a)
		case "-tpmdev":
			if _, err := next(&i, a); err != nil {
				return nil, err
			}
			s.note("the TPM and its state are not carried over: set boot.tpm to \"required\" in the policy for a new, empty one")
		case "-virtfs", "-fsdev":
			if _, err := next(&i, a); err != nil {
				return nil, err
			}
			s.note("host file sharing not carried over: Scuro VMs never share host folders")
		default:
			// Options that take a value and mean nothing here are skipped with
			// it; flags without one just fall through. Unknown options are not
			// an error: a command line is full of knobs Scuro replaces.
			if skipsValue[a] {
				if _, err := next(&i, a); err != nil {
					return nil, err
				}
			}
		}
	}
	if pflash > 0 {
		s.Firmware = "uefi"
	}
	for _, d := range drives {
		if d.media == "cdrom" {
			s.note("CD-ROM %s not carried over", d.file)
			continue
		}
		disk := Disk{Label: d.id, Path: d.file, Format: d.format, Boot: d.boot}
		if disk.Label == "" {
			disk.Label = d.label
		}
		if disk.Label == "" {
			disk.Label = fmt.Sprintf("drive %d", len(s.Disks)+1)
		}
		if d.id != "" && devBoot[d.id] > 0 {
			disk.Boot = devBoot[d.id]
		}
		switch {
		case devBus[d.id] != "" && d.id != "":
			disk.Bus = devBus[d.id]
		case d.iface == "virtio":
			disk.Bus = "virtio"
		case d.iface == "ide" || d.iface == "scsi" || d.iface == "sd":
			disk.Bus = "sata"
		}
		s.Disks = append(s.Disks, disk)
	}
	if len(s.Disks) == 0 {
		return nil, errors.New("the command line has no disk (-drive file=..., -hda ...)")
	}
	return s, nil
}

// skipsValue lists QEMU options that take one value and have no meaning for
// an import.
var skipsValue = map[string]bool{
	"-machine": true, "-M": true, "-cpu": true, "-accel": true, "-display": true, "-vga": true,
	"-serial": true, "-monitor": true, "-vnc": true, "-spice": true, "-chardev": true, "-object": true,
	"-boot": true, "-rtc": true, "-usbdevice": true, "-soundhw": true, "-audiodev": true,
	"-pidfile": true, "-uuid": true, "-global": true, "-smbios": true, "-mon": true, "-qmp": true,
	"-fw_cfg": true, "-parallel": true, "-k": true, "-S": false, "-D": true, "-d": true,
	"-runas": true, "-chroot": true, "-sandbox": true, "-readconfig": true, "-writeconfig": true,
	"-blockdev": true, "-mem-path": true, "-numa": true, "-overcommit": true, "-msg": true,
}

// qemuSizeMiB reads QEMU's size syntax (4096 = MiB, 4G, 512M, 1T).
func qemuSizeMiB(s string) (int, error) {
	if s == "" {
		return 0, errors.New("empty size")
	}
	unit := "m"
	num := s
	if last := s[len(s)-1]; last < '0' || last > '9' {
		unit, num = strings.ToLower(string(last)), s[:len(s)-1]
		if strings.HasSuffix(strings.ToLower(num), "i") { // 4Gi? not QEMU, but harmless
			num = num[:len(num)-1]
		}
	}
	return memoryMiB(num, unit)
}

// ---- disk files ----

// Format names the image formats SniffFormat tells apart. Anything else is
// treated as a raw disk.
const (
	FormatRaw   = "raw"
	FormatQCOW2 = "qcow2"
	FormatVMDK  = "vmdk"
	FormatVHDX  = "vhdx"
	FormatVDI   = "vdi"
)

// SniffFormat reads the first bytes of a disk file and names its format.
// Only qcow2, VMDK, VHDX and VDI have a signature there; everything else
// (including VHD, which has a footer, not a header) is reported as raw, so a
// caller that was told otherwise by the source trusts the source.
func SniffFormat(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	head := make([]byte, 512)
	n, err := io.ReadFull(f, head)
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, io.EOF) {
		return "", err
	}
	head = head[:n]
	switch {
	case bytes.HasPrefix(head, []byte("QFI\xfb")):
		return FormatQCOW2, nil
	case bytes.HasPrefix(head, []byte("KDMV")), bytes.HasPrefix(head, []byte("# Disk DescriptorFile")):
		return FormatVMDK, nil
	case bytes.HasPrefix(head, []byte("vhdxfile")):
		return FormatVHDX, nil
	case bytes.Contains(head[:min(len(head), 64)], []byte("<<< ")) && bytes.Contains(head, []byte("VirtualBox Disk Image")):
		return FormatVDI, nil
	}
	return FormatRaw, nil
}
