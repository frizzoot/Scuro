// Package vm builds the QEMU command line for one Scuro VM.
//
// The machine is minimal, with -nodefaults: a virtio-blk root disk
// (data and dm-verity hash tree in one image), an optional scratch disk,
// vhost-vsock, an optional set of VFIO devices behind one PCIe root port,
// and a serial console written to a file. No NIC, no display, no USB, no
// host filesystem sharing. Every device gets a fixed PCI address so the
// guest sees the same /dev/vdX names on every boot.
//
// What differs between x86-64 and 64-bit ARM is in machine.go. On x86-64, q35
// is used for every VM rather than the microvm machine type: VFIO needs PCIe,
// and one code path is easier to audit. microvm for CPU-only guests can come
// back once boot time and footprint are measured on real hardware.
package vm

import (
	"errors"
	"fmt"
	"path/filepath"
	"scuro/internal/vaultformat"
	"sort"
	"strconv"
	"strings"

	"scuro/internal/chansec"
	"scuro/internal/policy"
)

// Verity describes the dm-verity layout of the root image: data blocks
// first, then a verity superblock, then the hash tree, all in one file.
// It comes from the image's signed manifest, never from the guest.
type Verity struct {
	DataBlocks uint64 // number of 4096-byte data blocks
	RootHash   string // hex sha256
	Salt       string // hex, or "-" for none
}

// Volume is a signed read-only data disk, verified by dm-verity in the guest.
type Volume struct {
	Name   string // validated by the policy; also names the dm device
	Mount  string // from the policy
	File   string // absolute path; read-only
	Verity Verity // from the volume's signed manifest
}

// Config is everything needed to start one VM. The privileged helper fills
// it from a validated policy and paths it chose itself.
type Config struct {
	// Arch is the architecture of the guest and the host, as Go names it.
	// Empty: the one that this program was built for. Only tests set it.
	Arch      string
	QEMU      string // absolute path to the program that QEMUProgram names
	Name      string
	CID       uint32
	VCPUs     int
	MemoryMiB int
	Kernel    string // absolute path to the guest kernel
	RootImage string // absolute path; read-only
	Verity    Verity
	Scratch   string // absolute path to a raw scratch file, or ""
	// ScratchPlain tells the guest agent to use the scratch disk without
	// encryption (policy or host opt-out). The default is encrypted.
	ScratchPlain bool
	Volumes      []Volume
	// Vault is the absolute path to the VM's persistent disk file, or "".
	// VaultPlain tells the agent not to encrypt it (policy opt-out); the
	// default is encrypted, with the key sealed in the vTPM.
	Vault      string
	VaultPlain bool
	GPUs       []string // PCI addresses, already bound to vfio-pci
	QMPSocket  string   // absolute path
	ConsoleLog string   // absolute path
	// ConsoleSocket, when set, makes the serial console a unix socket QEMU
	// listens on (one client at a time) instead of a plain file; the log still
	// gets every byte the guest writes, attached or not.
	ConsoleSocket string // absolute path
	// TrustKey is the router's public key (chansec text form) for the guest
	// agent to pin, or "" for a VM without a secure channel.
	TrustKey string
	// VRAMWipe is what the agent does about GPU memory: "exit" (zero it
	// after the workload), "first,exit" (also before, because the card may
	// hold an earlier VM's data) or "off". Empty means the agent default
	// (off; the helper always sets it for GPU VMs).
	VRAMWipe string
	// TPMSocket is the control socket of this VM's swtpm, or "" for no TPM.
	TPMSocket string
	// TPMRequired tells the agent to refuse to start the workload when it
	// cannot measure (otherwise it warns and goes on).
	TPMRequired bool
	// KernelSHA256 is the kernel's hash from the signed manifest. With a TPM
	// it goes on the command line, so the guest measures it too.
	KernelSHA256 string
	// PeerDisk is a small read-only file holding this VM's end-to-end
	// identity (see chansec.PeerCA), or "" when VM-to-VM streams are not
	// encrypted end to end.
	PeerDisk string
	// UpgradeDisk is a small file that carries one step of an approved vault
	// upgrade into the guest and its answer back (vaultformat.Upgrade). It
	// is not on the kernel command line.
	UpgradeDisk string

	// Disk boot, for imported OS images (docs/import.md). With Disk set the
	// guest boots from its own disk through firmware, not from Kernel and
	// RootImage, and none of the agent-only features (scratch, vault, volumes,
	// secure channel, kernel command line) apply: validate refuses them.
	//
	// Disk is the absolute path of the VM's own raw disk (writable).
	Disk string
	// DiskBus is how the guest sees it: DiskVirtio (default), DiskSATA or DiskNVMe.
	DiskBus string
	// UEFICode and UEFIVars are the OVMF firmware (read-only) and this VM's
	// own writable copy of its variable store. Both empty: BIOS (SeaBIOS).
	UEFICode, UEFIVars string
	// AgentConfig is an absolute path to a small text file of scuro.* settings
	// that the Scuro agent, installed as a service in an imported guest, reads
	// through QEMU's fw_cfg (entry opt/scuro/agent). It stands in for the
	// kernel command line, which an imported guest does not get. "" for a guest
	// without the agent.
	AgentConfig string
}

// VsockFD is the descriptor on which QEMU finds the open vhost-vsock device:
// the first one after stdio. The caller opens the device, because the kernel
// ties it to the network namespace of the process that does, and QEMU has a
// namespace of its own. Where systemd isolates vsock per namespace (version 263
// and later), a guest whose QEMU opened the device cannot reach the router.
const VsockFD = 3

// AgentConfigEntry is the fw_cfg entry name the guest agent reads.
const AgentConfigEntry = "opt/scuro/agent"

// Disk buses for Config.DiskBus.
const (
	DiskVirtio = "virtio"
	DiskSATA   = "sata"
	DiskNVMe   = "nvme"
)

// Vault disk mode on the guest kernel command line. The agent treats a
// missing or unknown value as VaultSeal, so it fails safe.
const (
	VaultCmdlineKey = "scuro.vault"
	VaultSeal       = "seal"
	VaultPlain      = "plain"
)

// PeerSerial is the virtio serial of the disk carrying the end-to-end
// identity.
const PeerSerial = "scuro-peer"

// FromPolicy fills the policy-derived fields of a Config.
func (c *Config) FromPolicy(p *policy.Policy) {
	c.Name = p.Name
	c.VCPUs = p.Resources.VCPUs
	c.MemoryMiB = p.Resources.MemoryMiB
	if p.GPU.Mode == policy.GPUVFIO {
		c.GPUs = append([]string(nil), p.GPU.Devices...)
	}
}

const agentPath = "/usr/lib/scuro/agent"

// Scratch disk mode on the guest kernel command line. The agent treats a
// missing or unknown value as ScratchEncrypt, so it fails safe.
const (
	ScratchCmdlineKey = "scuro.scratch"
	ScratchEncrypt    = "encrypt"
	ScratchPlain      = "plain"
)

// Kernel command line for every guest. The root is a dm-verity device
// built by the kernel itself (dm-mod.create), so no initrd is needed and
// the guest cannot boot from unverified data. init is the Scuro agent.
// KernelCmdline reports the exact native guest boot options for vault records.
func (c *Config) KernelCmdline() string { return c.cmdline() }

func (c *Config) cmdline() string {
	// Disks appear in PCI slot order: root, then scratch if any, then volumes.
	disks := []string{"/dev/vda"}
	next := byte('b')
	if c.Scratch != "" {
		next++
	}
	devices := "root,,,ro," + verityTable("/dev/vda", c.Verity)
	var mounts []string
	for _, v := range c.Volumes {
		disk := "/dev/vd" + string(next)
		next++
		disks = append(disks, disk)
		// The kernel builds these too, from hashes in the signed manifests,
		// so the guest never sees an unverified volume.
		devices += ";vol-" + v.Name + ",,,ro," + verityTable(disk, v.Verity)
		mounts = append(mounts, v.Name+":"+v.Mount)
	}
	args := []string{
		"console=" + c.machine().console,
		"panic=-1",
		// Warnings and errors only: quiet enough for a fast boot, but a
		// failing driver or a hang still leaves a trace in the console log.
		"loglevel=4",
		"dm-mod.waitfor=" + strings.Join(disks, ","),
		`dm-mod.create="` + devices + `"`,
		"root=/dev/dm-0",
		"rootfstype=erofs",
		"ro",
		"init=" + agentPath,
	}
	if len(mounts) > 0 {
		args = append(args, "scuro.volumes="+strings.Join(mounts, ","))
	}
	if c.Scratch != "" {
		mode := ScratchEncrypt
		if c.ScratchPlain {
			mode = ScratchPlain
		}
		args = append(args, ScratchCmdlineKey+"="+mode)
	}
	if c.Vault != "" {
		mode := VaultSeal
		if c.VaultPlain {
			mode = VaultPlain
		}
		args = append(args, VaultCmdlineKey+"="+mode)
	}
	if c.TrustKey != "" {
		args = append(args, chansec.CmdlineKey+"="+c.TrustKey)
	}
	if c.TPMSocket != "" {
		mode := "on"
		if c.TPMRequired {
			mode = "required"
		}
		args = append(args, "scuro.tpm="+mode)
		if c.KernelSHA256 != "" {
			args = append(args, "scuro.kernel_sha256="+c.KernelSHA256)
		}
	}
	if c.PeerDisk != "" {
		// Tells the agent the disk must be there: a VM meant to be
		// end-to-end never falls back to plain text because a disk is
		// missing. It is measured with the rest of the command line.
		args = append(args, "scuro.e2e=on")
	}
	if c.VRAMWipe != "" && len(c.GPUs) > 0 {
		args = append(args, "scuro.vram_wipe="+c.VRAMWipe)
	}
	return strings.Join(args, " ")
}

// verityTable is the dm-verity table for a disk laid out as data, then a verity
// superblock, then the hash tree.
func verityTable(disk string, v Verity) string {
	const blk = 4096
	sectors := v.DataBlocks * (blk / 512)
	hashStart := v.DataBlocks + 1
	return fmt.Sprintf("0 %d verity 1 %s %s %d %d %d %d sha256 %s %s",
		sectors, disk, disk, blk, blk, v.DataBlocks, hashStart, v.RootHash, v.Salt)
}

// Fixed PCI slots on pcie.0.
const (
	slotVsock   = 0x2
	slotRoot    = 0x3
	slotScratch = 0x4
	slotVolBase = 0x5 // up to maxVolumes
	slotVault   = slotVolBase + maxVolumes
	slotPeer    = slotVault + 1
	slotUpgrade = slotVault + 2
	slotGPUBase = 0x10 // one root port per GPU slot from here
)

// diskArgs is the boot disk and firmware of a disk-boot guest.
func (c *Config) diskArgs() []string {
	var a []string
	if c.UEFICode != "" {
		a = append(a,
			"-drive", "if=pflash,format=raw,unit=0,readonly=on,file="+c.UEFICode,
			"-drive", "if=pflash,format=raw,unit=1,file="+c.UEFIVars,
		)
	}
	// Like the scratch disk: no host page cache, native AIO, so the guest's
	// disk speed tracks the real disk and its data does not linger in host RAM.
	a = append(a, "-drive", "if=none,id=disk,format=raw,discard=unmap,cache=none,aio=native,file="+c.Disk)
	switch c.DiskBus {
	case DiskSATA:
		a = append(a, "-device", "ide-hd,drive=disk,bus=ide.0,bootindex=0,serial=scuro-disk")
	case DiskNVMe:
		a = append(a, "-device", fmt.Sprintf("nvme,drive=disk,serial=scuro-disk,bootindex=0,addr=%#x", slotRoot))
	default:
		a = append(a,
			"-object", "iothread,id=iodisk",
			"-device", fmt.Sprintf("virtio-blk-pci,drive=disk,serial=scuro-disk,iothread=iodisk,num-queues=%d,bootindex=0,addr=%#x", c.VCPUs, slotRoot),
		)
	}
	return a
}

// Argv validates c and returns QEMU's argv (argv[0] is c.QEMU).
func (c *Config) Argv() ([]string, error) {
	if err := c.validate(); err != nil {
		return nil, err
	}
	a := []string{
		c.QEMU,
		"-name", "scuro-" + c.Name + ",debug-threads=on",
		"-nodefaults",
		"-no-user-config",
		"-no-reboot",
		"-display", "none",
		"-machine", c.machine().options,
		"-cpu", "host",
		"-smp", strconv.Itoa(c.VCPUs),
		"-m", strconv.Itoa(c.MemoryMiB) + "M",
		// Seccomp: no obsolete syscalls, no privilege changes, no exec,
		// no scheduler/affinity changes.
		"-sandbox", "on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny",
		"-chardev", c.consoleChardev(),
		"-serial", "chardev:console",
		"-qmp", "unix:" + c.QMPSocket + ",server=on,wait=off",
		"-device", fmt.Sprintf("vhost-vsock-pci,guest-cid=%d,vhostfd=%d,addr=%#x", c.CID, VsockFD, slotVsock),
	}
	if c.Disk != "" {
		a = append(a, c.diskArgs()...)
		if c.AgentConfig != "" {
			a = append(a, "-fw_cfg", "name="+AgentConfigEntry+",file="+c.AgentConfig)
		}
	} else {
		a = append(a,
			"-kernel", c.Kernel,
			"-append", c.cmdline(),
			"-drive", "if=none,id=root,format=raw,readonly=on,file="+c.RootImage,
			"-device", fmt.Sprintf("virtio-blk-pci,drive=root,serial=scuro-root,addr=%#x", slotRoot),
		)
	}
	if c.Scratch != "" {
		a = append(a,
			// The scratch disk bypasses the host page cache (cache=none, native AIO) and
			// has its own I/O thread with one queue per vCPU: guest disk speed then tracks
			// the real disk, and guest data does not linger in host memory.
			"-object", "iothread,id=ioscratch",
			"-drive", "if=none,id=scratch,format=raw,discard=unmap,cache=none,aio=native,file="+c.Scratch,
			"-device", fmt.Sprintf("virtio-blk-pci,drive=scratch,serial=scuro-scratch,iothread=ioscratch,num-queues=%d,addr=%#x", c.VCPUs, slotScratch),
		)
	}
	if c.Vault != "" {
		a = append(a,
			// Like scratch: no host page cache, own I/O thread.
			"-object", "iothread,id=iovault",
			"-drive", "if=none,id=vault,format=raw,discard=unmap,cache=none,aio=native,file="+c.Vault,
			"-device", fmt.Sprintf("virtio-blk-pci,drive=vault,serial=scuro-vault,iothread=iovault,num-queues=%d,addr=%#x", c.VCPUs, slotVault),
		)
	}
	if c.TPMSocket != "" {
		// swtpm, a separate sandboxed process, holds the TPM; QEMU only
		// relays commands to it.
		a = append(a,
			"-chardev", "socket,id=chrtpm,path="+c.TPMSocket,
			"-tpmdev", "emulator,id=tpm0,chardev=chrtpm",
			"-device", c.machine().tpm+",tpmdev=tpm0",
		)
	}
	for i, v := range c.Volumes {
		a = append(a,
			"-drive", fmt.Sprintf("if=none,id=vol%d,format=raw,readonly=on,file=%s", i, v.File),
			"-device", fmt.Sprintf("virtio-blk-pci,drive=vol%d,serial=scuro-vol-%d,addr=%#x", i, i, slotVolBase+i),
		)
	}
	if c.PeerDisk != "" {
		// After the volumes in slot order, so their /dev/vdX names stay put.
		a = append(a,
			"-drive", "if=none,id=peer,format=raw,readonly=on,file="+c.PeerDisk,
			"-device", fmt.Sprintf("virtio-blk-pci,drive=peer,serial=%s,addr=%#x", PeerSerial, slotPeer),
		)
	}
	if c.UpgradeDisk != "" {
		a = append(a,
			"-drive", "if=none,id=upgrade,format=raw,file="+c.UpgradeDisk,
			"-device", fmt.Sprintf("virtio-blk-pci,drive=upgrade,serial=%s,addr=%#x", vaultformat.UpgradeSerial, slotUpgrade),
		)
	}
	// Group GPU functions by physical slot (domain:bus:device) so a GPU and
	// its audio function stay one multifunction device in the guest.
	slots := map[string][]string{}
	for _, g := range c.GPUs {
		slot := g[:len(g)-2]
		slots[slot] = append(slots[slot], g)
	}
	keys := make([]string, 0, len(slots))
	for k := range slots {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for i, k := range keys {
		port := fmt.Sprintf("rp%d", i)
		a = append(a, "-device", fmt.Sprintf("pcie-root-port,id=%s,bus=pcie.0,chassis=%d,addr=%#x", port, i+1, slotGPUBase+i))
		fns := slots[k]
		sort.Strings(fns)
		for _, fn := range fns {
			f := fn[len(fn)-1:]
			// rombar=0: the guest firmware must not run the card's option ROM.
			// On a headless guest the NVIDIA video BIOS hangs SeaBIOS in real
			// mode (seen on an RTX 3070), and running device-supplied code
			// in firmware is not something a compute guest needs; the driver
			// reads the VBIOS itself.
			dev := fmt.Sprintf("vfio-pci,host=%s,bus=%s,addr=0x0.%s,rombar=0", fn, port, f)
			if f == "0" && len(fns) > 1 {
				dev += ",multifunction=on"
			}
			a = append(a, "-device", dev)
		}
	}
	return a, nil
}

// consoleChardev is the -chardev value for the guest's serial port.
func (c *Config) consoleChardev() string {
	if c.ConsoleSocket != "" {
		return "socket,id=console,path=" + c.ConsoleSocket + ",server=on,wait=off,logfile=" + c.ConsoleLog
	}
	return "file,id=console,path=" + c.ConsoleLog
}

func (c *Config) validate() error {
	var errs []error
	if err := c.supported(); err != nil {
		errs = append(errs, fmt.Errorf("vm: %w", err))
	}
	// QEMU splits option values on ',', so a comma in any path would let it
	// inject options. Newlines and quotes have no business in these paths.
	paths := map[string]string{"qemu": c.QEMU, "qmp socket": c.QMPSocket, "console log": c.ConsoleLog}
	if c.ConsoleSocket != "" {
		paths["console socket"] = c.ConsoleSocket
	}
	if c.Disk != "" {
		paths["disk"] = c.Disk
		if c.Kernel != "" || c.RootImage != "" || c.Scratch != "" || c.Vault != "" || c.TrustKey != "" || len(c.Volumes) > 0 {
			errs = append(errs, errors.New("vm: a disk-boot guest has no kernel, root image, scratch, vault, volumes or kernel command line (its agent settings go in AgentConfig)"))
		}
		if c.AgentConfig != "" {
			paths["agent settings"] = c.AgentConfig
		}
		switch c.DiskBus {
		case "", DiskVirtio, DiskSATA, DiskNVMe:
		default:
			errs = append(errs, fmt.Errorf("vm: bad disk bus %q", c.DiskBus))
		}
		if (c.UEFICode == "") != (c.UEFIVars == "") {
			errs = append(errs, errors.New("vm: UEFI needs both the firmware and the variable store"))
		}
		if c.UEFICode != "" {
			paths["uefi firmware"], paths["uefi variables"] = c.UEFICode, c.UEFIVars
		}
	} else {
		if c.AgentConfig != "" {
			errs = append(errs, errors.New("vm: agent settings through fw_cfg are for disk-boot guests. A Scuro image gets them on its kernel command line"))
		}
		paths["kernel"], paths["root image"] = c.Kernel, c.RootImage
	}
	for name, p := range paths {
		if err := checkPath(p); err != nil {
			errs = append(errs, fmt.Errorf("vm: %s: %w", name, err))
		}
	}
	if c.Scratch != "" {
		if err := checkPath(c.Scratch); err != nil {
			errs = append(errs, fmt.Errorf("vm: scratch: %w", err))
		}
	}
	if c.Vault != "" {
		if err := checkPath(c.Vault); err != nil {
			errs = append(errs, fmt.Errorf("vm: vault: %w", err))
		}
	}
	if c.PeerDisk != "" {
		if err := checkPath(c.PeerDisk); err != nil {
			errs = append(errs, fmt.Errorf("vm: peer disk: %w", err))
		}
	}
	if c.UpgradeDisk != "" {
		if err := checkPath(c.UpgradeDisk); err != nil {
			errs = append(errs, fmt.Errorf("vm: upgrade disk: %w", err))
		}
		if c.Vault == "" || c.VaultPlain {
			errs = append(errs, errors.New("vm: an upgrade disk needs a sealed vault"))
		}
	}
	if c.TPMSocket != "" {
		if err := checkPath(c.TPMSocket); err != nil {
			errs = append(errs, fmt.Errorf("vm: tpm socket: %w", err))
		}
	}
	if c.KernelSHA256 != "" && !isHex(c.KernelSHA256, 64) {
		errs = append(errs, errors.New("vm: bad kernel hash"))
	}
	switch c.VRAMWipe {
	case "", "off", "exit", "first,exit":
	default:
		errs = append(errs, fmt.Errorf("vm: bad GPU memory wipe %q", c.VRAMWipe))
	}
	if c.TrustKey != "" {
		if _, err := chansec.DecodePin(c.TrustKey); err != nil {
			errs = append(errs, fmt.Errorf("vm: trust key: %w", err))
		}
	}
	if len(c.Volumes) > maxVolumes {
		errs = append(errs, errors.New("vm: too many volumes"))
	}
	for _, v := range c.Volumes {
		if err := checkPath(v.File); err != nil {
			errs = append(errs, fmt.Errorf("vm: volume %s: %w", v.Name, err))
		}
		if !validName(v.Name) {
			errs = append(errs, fmt.Errorf("vm: bad volume name %q", v.Name))
		}
		if v.Mount != "/models" && v.Mount != "/data" && v.Mount != "/driver" {
			errs = append(errs, fmt.Errorf("vm: bad volume mount %q", v.Mount))
		}
		if badBlocks(v.Verity) || !isHex(v.Verity.RootHash, 64) || !isHex(v.Verity.Salt, -1) {
			errs = append(errs, fmt.Errorf("vm: volume %s: verity data_blocks, root hash and salt are required", v.Name))
		}
	}
	if c.CID < 3 || c.CID == 0xFFFFFFFF {
		errs = append(errs, fmt.Errorf("vm: CID %d is reserved", c.CID))
	}
	if c.VCPUs < 1 || c.MemoryMiB < 32 {
		errs = append(errs, errors.New("vm: vcpus and memory must come from a validated policy"))
	}
	if c.Disk == "" && (badBlocks(c.Verity) || !isHex(c.Verity.RootHash, 64) || !(c.Verity.Salt == "-" || isHex(c.Verity.Salt, -1))) {
		errs = append(errs, errors.New("vm: verity data_blocks, 64-hex root hash and salt are required"))
	}
	if len(c.GPUs) > 8 {
		errs = append(errs, errors.New("vm: too many GPU functions"))
	}
	for _, g := range c.GPUs {
		if !policy.ValidPCIAddr(g) {
			errs = append(errs, fmt.Errorf("vm: bad PCI address %q", g))
		}
	}
	if !validName(c.Name) {
		errs = append(errs, fmt.Errorf("vm: bad name %q", c.Name))
	}
	return errors.Join(errs...)
}

// badBlocks refuses a size whose number of sectors, with the hash tree behind
// it, would overflow in the verity table.
func badBlocks(v Verity) bool { return v.DataBlocks == 0 || v.DataBlocks > 1<<40 }

// maxVolumes is the policy's two data volumes (/models, /data) and the
// GPU driver volume (/driver).
const maxVolumes = 3

func checkPath(p string) error {
	if p == "" || !filepath.IsAbs(p) || filepath.Clean(p) != p {
		return fmt.Errorf("%q must be a clean absolute path", p)
	}
	if strings.ContainsAny(p, ",\n\r\"'=\x00") {
		return fmt.Errorf("%q contains a character QEMU would interpret", p)
	}
	return nil
}

func isHex(s string, n int) bool {
	if s == "" || (n >= 0 && len(s) != n) {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func validName(s string) bool {
	if len(s) < 1 || len(s) > 63 || s[0] < 'a' || s[0] > 'z' {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}
