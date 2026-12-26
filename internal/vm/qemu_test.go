package vm

import (
	"strings"
	"testing"
)

func base() Config {
	return Config{
		Arch: "amd64", QEMU: "/usr/bin/qemu-system-x86_64", Name: "gpu-service", CID: 3, VCPUs: 4, MemoryMiB: 8192,
		Kernel: "/var/lib/scuro/images/vmlinuz", RootImage: "/var/lib/scuro/images/base.raw",
		Verity:    Verity{DataBlocks: 2560, RootHash: strings.Repeat("ab", 32), Salt: "-"},
		Scratch:   "/var/lib/scuro/vms/gpu-service/scratch.raw",
		GPUs:      []string{"0000:01:00.1", "0000:01:00.0"},
		QMPSocket: "/run/scuro/vms/gpu-service/qmp.sock", ConsoleLog: "/var/log/scuro/gpu-service.console",
	}
}

func TestArgv(t *testing.T) {
	c := base()
	a, err := c.Argv()
	if err != nil {
		t.Fatal(err)
	}
	s := strings.Join(a, " ")
	for _, want := range []string{
		"-nodefaults", "-sandbox on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny",
		"vhost-vsock-pci,guest-cid=3,vhostfd=3,addr=0x2",
		"readonly=on,file=/var/lib/scuro/images/base.raw",
		"vfio-pci,host=0000:01:00.0,bus=rp0,addr=0x0.0,rombar=0,multifunction=on",
		"vfio-pci,host=0000:01:00.1,bus=rp0,addr=0x0.1,rombar=0",
		"verity 1 /dev/vda /dev/vda 4096 4096 2560 2561 sha256 " + strings.Repeat("ab", 32) + " -",
		"init=/usr/lib/scuro/agent",
		"discard=unmap,cache=none,aio=native,file=/var/lib/scuro/vms/gpu-service/scratch.raw",
		"serial=scuro-scratch,iothread=ioscratch,num-queues=4",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("argv missing %q\n%s", want, s)
		}
	}
	for _, bad := range []string{"-netdev", "-nic", "virtio-net", "-virtfs", "-fsdev", "-usb", "-vga"} {
		if strings.Contains(s, bad) {
			t.Errorf("argv contains %q", bad)
		}
	}
}

func TestArgvRejects(t *testing.T) {
	cases := map[string]func(*Config){
		"comma in path": func(c *Config) { c.RootImage = "/x/a.raw,readonly=off" },
		"relative path": func(c *Config) { c.Kernel = "vmlinuz" },
		"dotdot path":   func(c *Config) { c.Kernel = "/var/lib/../../etc/shadow" },
		"reserved cid":  func(c *Config) { c.CID = 2 },
		"no verity":     func(c *Config) { c.Verity.RootHash = "" },
		"bad salt":      func(c *Config) { c.Verity.Salt = "zz" },
		"bad gpu":       func(c *Config) { c.GPUs = []string{"0000:01:00.0,x-foo=1"} },
		"bad name":      func(c *Config) { c.Name = "a,b" },
		"no memory":     func(c *Config) { c.MemoryMiB = 0 },
		"bad trust key": func(c *Config) { c.TrustKey = "abc init=/bin/sh" },
		"bad wipe":      func(c *Config) { c.VRAMWipe = "off init=/bin/sh" },
		"huge root":     func(c *Config) { c.Verity.DataBlocks = 1<<64 - 1 },
	}
	for name, mutate := range cases {
		c := base()
		mutate(&c)
		if _, err := c.Argv(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestVolumes(t *testing.T) {
	v := func(name, mount string, blocks uint64) Volume {
		return Volume{Name: name, Mount: mount, File: "/v/" + name + "/volume.raw",
			Verity: Verity{DataBlocks: blocks, RootHash: strings.Repeat("c", 64), Salt: "ef"}}
	}
	c := base()
	c.Scratch = "/s/scratch.raw"
	c.Volumes = []Volume{v("model", "/models", 7), v("set", "/data", 9), v("drv", "/driver", 5)}
	a, err := c.Argv()
	if err != nil {
		t.Fatal(err)
	}
	all := strings.Join(a, " ")
	for _, want := range []string{
		"if=none,id=vol0,format=raw,readonly=on,file=/v/model/volume.raw",
		"virtio-blk-pci,drive=vol1,serial=scuro-vol-1,addr=0x6",
		// With scratch at vdb, the volumes are vdc and vdd.
		"dm-mod.waitfor=/dev/vda,/dev/vdc,/dev/vdd,/dev/vde",
		";vol-model,,,ro,0 56 verity 1 /dev/vdc /dev/vdc 4096 4096 7 8 sha256 ",
		";vol-set,,,ro,0 72 verity 1 /dev/vdd /dev/vdd 4096 4096 9 10 sha256 ",
		"scuro.volumes=model:/models,set:/data,drv:/driver",
		"scuro.scratch=encrypt",
	} {
		if !strings.Contains(all, want) {
			t.Errorf("missing %q in\n%s", want, all)
		}
	}
	c.ScratchPlain = true
	if !strings.Contains(c.cmdline(), " scuro.scratch=plain") || strings.Contains(c.cmdline(), "=encrypt") {
		t.Errorf("plain scratch not on the cmdline: %s", c.cmdline())
	}
	// Without scratch, the first volume is vdb, and no scratch mode is sent.
	c.Scratch, c.ScratchPlain = "", false
	if strings.Contains(c.cmdline(), "scuro.scratch") {
		t.Error("scratch mode sent without a scratch disk")
	}
	a, _ = c.Argv()
	if !strings.Contains(strings.Join(a, " "), ";vol-model,,,ro,0 56 verity 1 /dev/vdb /dev/vdb") {
		t.Error("volume disk letter is wrong without scratch")
	}
	// x86 truncates a longer kernel command line, which would lose the volumes.
	long := strings.Repeat("a", 63)
	c.Volumes = []Volume{v(long, "/models", 1<<40), v(long+"b"[:0], "/data", 1<<40)}
	c.Scratch = "/s/scratch.raw"
	if n := len(c.cmdline()); n >= 2048 {
		t.Errorf("command line is %d bytes", n)
	}

	for name, bad := range map[string]Volume{
		"mount":   v("model", "/etc", 7),
		"name":    v("a,b", "/models", 7),
		"path":    {Name: "model", Mount: "/models", File: "/v/a,b", Verity: v("x", "/data", 1).Verity},
		"blocks":  v("model", "/models", 0),
		"no salt": {Name: "model", Mount: "/models", File: "/v/x", Verity: Verity{DataBlocks: 1, RootHash: strings.Repeat("c", 64)}},
	} {
		c := base()
		c.Volumes = []Volume{bad}
		if _, err := c.Argv(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	c = base()
	c.Volumes = []Volume{v("a", "/models", 1), v("b", "/data", 1), v("c", "/driver", 1), v("d", "/data", 1)}
	if _, err := c.Argv(); err == nil {
		t.Error("too many volumes accepted")
	}
}

func TestTrustKeyOnCmdline(t *testing.T) {
	c := base()
	key := "mldsa65." + strings.Repeat("A", 43) // 32 zero bytes, base64url
	c.TrustKey = key
	a, err := c.Argv()
	if err != nil {
		t.Fatal(err)
	}
	if s := strings.Join(a, " "); !strings.Contains(s, " scuro.trust="+key) {
		t.Errorf("cmdline lacks trust key:\n%s", s)
	}
	c.TrustKey = ""
	a, _ = c.Argv()
	if strings.Contains(strings.Join(a, " "), "scuro.trust") {
		t.Error("trust key set without one")
	}
}

func TestCmdlineVRAMWipe(t *testing.T) {
	c := base()
	if strings.Contains(c.cmdline(), "scuro.vram_wipe") {
		t.Error("unset option must not appear")
	}
	c.VRAMWipe = "first,exit"
	if !strings.Contains(c.cmdline(), " scuro.vram_wipe=first,exit") {
		t.Errorf("option missing: %s", c.cmdline())
	}
	c.GPUs = nil
	if strings.Contains(c.cmdline(), "scuro.vram_wipe") {
		t.Error("a VM without a GPU must not get the option")
	}
}

func TestArgvTPM(t *testing.T) {
	c := base()
	if a, _ := c.Argv(); strings.Contains(strings.Join(a, " "), "tpm") {
		t.Fatal("no TPM was asked for")
	}
	c.TPMSocket, c.KernelSHA256 = "/run/vm/swtpm.sock", strings.Repeat("cd", 32)
	a, err := c.Argv()
	if err != nil {
		t.Fatal(err)
	}
	s := strings.Join(a, " ")
	for _, want := range []string{
		"socket,id=chrtpm,path=/run/vm/swtpm.sock", "emulator,id=tpm0,chardev=chrtpm", "tpm-tis,tpmdev=tpm0",
		"scuro.tpm=on", "scuro.kernel_sha256=" + strings.Repeat("cd", 32),
	} {
		if !strings.Contains(s, want) {
			t.Errorf("argv missing %q\n%s", want, s)
		}
	}
	c.TPMRequired = true
	if a, _ := c.Argv(); !strings.Contains(strings.Join(a, " "), "scuro.tpm=required") {
		t.Error("required mode not passed to the guest")
	}
	c.TPMSocket = "/run/vm/x,server=on"
	if _, err := c.Argv(); err == nil {
		t.Error("a comma in the socket path must be refused")
	}
}

func TestVault(t *testing.T) {
	c := base()
	if strings.Contains(c.cmdline(), "scuro.vault") {
		t.Error("vault mode sent without a vault")
	}
	c.Vault = "/var/lib/scuro/vaults/gpu-service/vault.raw"
	a, err := c.Argv()
	if err != nil {
		t.Fatal(err)
	}
	all := strings.Join(a, " ")
	for _, want := range []string{
		"id=vault,format=raw,discard=unmap,cache=none,aio=native,file=/var/lib/scuro/vaults/gpu-service/vault.raw",
		"serial=scuro-vault,iothread=iovault,num-queues=4,addr=0x8",
		" scuro.vault=seal",
	} {
		if !strings.Contains(all, want) {
			t.Errorf("missing %q in\n%s", want, all)
		}
	}
	c.VaultPlain = true
	if !strings.Contains(c.cmdline(), " scuro.vault=plain") || strings.Contains(c.cmdline(), "vault=seal") {
		t.Errorf("plain vault not on the cmdline: %s", c.cmdline())
	}
	c.Vault = "/v/a,b"
	if _, err := c.Argv(); err == nil {
		t.Error("comma in the vault path accepted")
	}
}

func TestArgvPeerDisk(t *testing.T) {
	c := base()
	if a, _ := c.Argv(); strings.Contains(strings.Join(a, " "), PeerSerial) || strings.Contains(c.cmdline(), "scuro.e2e") {
		t.Fatal("peer disk without one asked for")
	}
	c.PeerDisk = "/run/scuro-helper/x/peer.img"
	a, err := c.Argv()
	if err != nil {
		t.Fatal(err)
	}
	s := strings.Join(a, " ")
	if !strings.Contains(s, "readonly=on,file=/run/scuro-helper/x/peer.img") || !strings.Contains(s, "serial=scuro-peer") {
		t.Errorf("peer disk missing or writable:\n%s", s)
	}
	if !strings.Contains(c.cmdline(), " scuro.e2e=on") {
		t.Error("cmdline lacks scuro.e2e=on")
	}
	c.PeerDisk = "/x,file=/etc/shadow"
	if _, err := c.Argv(); err == nil {
		t.Error("comma in peer disk path accepted")
	}
}

func diskBase() Config {
	return Config{
		Arch: "amd64", QEMU: "/usr/bin/qemu-system-x86_64", Name: "imported", CID: 4, VCPUs: 2, MemoryMiB: 2048,
		Disk: "/var/lib/scuro/disks/imported/disk.raw", DiskBus: DiskVirtio,
		QMPSocket: "/run/scuro/vms/imported/qmp.sock", ConsoleLog: "/var/log/scuro/imported.console",
	}
}

func TestArgvDiskBoot(t *testing.T) {
	c := diskBase()
	a, err := c.Argv()
	if err != nil {
		t.Fatal(err)
	}
	s := strings.Join(a, " ")
	for _, want := range []string{
		"-nodefaults", "-sandbox on,", "vhost-vsock-pci,guest-cid=4,vhostfd=3,addr=0x2",
		"id=disk,format=raw,discard=unmap,cache=none,aio=native,file=/var/lib/scuro/disks/imported/disk.raw",
		"virtio-blk-pci,drive=disk,serial=scuro-disk,iothread=iodisk,num-queues=2,bootindex=0,addr=0x3",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("argv missing %q\n%s", want, s)
		}
	}
	for _, not := range []string{"-kernel", "-append", "dm-mod", "scuro.", "pflash", "-netdev", "-nic"} {
		if strings.Contains(s, not) {
			t.Errorf("a disk-boot guest got %q\n%s", not, s)
		}
	}

	c.DiskBus = DiskSATA
	if a, _ := c.Argv(); !strings.Contains(strings.Join(a, " "), "ide-hd,drive=disk,bus=ide.0,bootindex=0") {
		t.Error("sata disk missing")
	}
	c.DiskBus = DiskNVMe
	if a, _ := c.Argv(); !strings.Contains(strings.Join(a, " "), "nvme,drive=disk,serial=scuro-disk,bootindex=0") {
		t.Error("nvme disk missing")
	}
	c.DiskBus = "floppy"
	if _, err := c.Argv(); err == nil {
		t.Error("unknown bus accepted")
	}

	c = diskBase()
	c.UEFICode, c.UEFIVars = "/usr/share/OVMF/OVMF_CODE_4M.fd", "/var/lib/scuro/disks/imported/vars.fd"
	a, err = c.Argv()
	if err != nil {
		t.Fatal(err)
	}
	s = strings.Join(a, " ")
	for _, want := range []string{
		"if=pflash,format=raw,unit=0,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.fd",
		"if=pflash,format=raw,unit=1,file=/var/lib/scuro/disks/imported/vars.fd",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("argv missing %q\n%s", want, s)
		}
	}
	c.UEFIVars = ""
	if _, err := c.Argv(); err == nil {
		t.Error("UEFI firmware without a variable store accepted")
	}
}

func TestArgvDiskBootRefusesAgentFeatures(t *testing.T) {
	for name, mod := range map[string]func(*Config){
		"kernel":  func(c *Config) { c.Kernel = "/k" },
		"root":    func(c *Config) { c.RootImage = "/r" },
		"scratch": func(c *Config) { c.Scratch = "/s" },
		"vault":   func(c *Config) { c.Vault = "/v" },
		"trust":   func(c *Config) { c.TrustKey = "k" },
		"volume":  func(c *Config) { c.Volumes = []Volume{{Name: "m", Mount: "/data", File: "/m"}} },
		"comma":   func(c *Config) { c.Disk = "/d,file=/etc/shadow" },
	} {
		c := diskBase()
		mod(&c)
		if _, err := c.Argv(); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestArgvDiskBootWithGPUAndTPM(t *testing.T) {
	c := diskBase()
	c.GPUs = []string{"0000:01:00.0", "0000:01:00.1"}
	c.TPMSocket = "/run/vm/swtpm.sock"
	a, err := c.Argv()
	if err != nil {
		t.Fatal(err)
	}
	s := strings.Join(a, " ")
	for _, want := range []string{"vfio-pci,host=0000:01:00.0,bus=rp0", "tpm-tis,tpmdev=tpm0"} {
		if !strings.Contains(s, want) {
			t.Errorf("argv missing %q", want)
		}
	}
}

func TestArgvDiskBootAgentSettings(t *testing.T) {
	c := diskBase()
	c.AgentConfig = "/run/vm/agent.conf"
	c.PeerDisk = "/run/vm/peer.img"
	a, err := c.Argv()
	if err != nil {
		t.Fatal(err)
	}
	s := strings.Join(a, " ")
	for _, want := range []string{"-fw_cfg name=opt/scuro/agent,file=/run/vm/agent.conf", "serial=scuro-peer"} {
		if !strings.Contains(s, want) {
			t.Errorf("argv missing %q\n%s", want, s)
		}
	}
	c.AgentConfig = "/run/vm/a,b"
	if _, err := c.Argv(); err == nil {
		t.Error("comma in the agent settings path accepted")
	}
	k := base()
	k.AgentConfig = "/run/vm/agent.conf"
	if _, err := k.Argv(); err == nil {
		t.Error("fw_cfg settings accepted for a Scuro image")
	}
}

func TestArgvConsoleSocket(t *testing.T) {
	c := diskBase()
	a, err := c.Argv()
	if err != nil {
		t.Fatal(err)
	}
	if s := strings.Join(a, " "); !strings.Contains(s, "-chardev file,id=console,path=/var/log/scuro/imported.console") || strings.Contains(s, "server=on,wait=off,logfile") {
		t.Errorf("default console is not a plain file\n%s", s)
	}
	c.ConsoleSocket = "/run/scuro/vms/imported/console.sock"
	a, err = c.Argv()
	if err != nil {
		t.Fatal(err)
	}
	want := "-chardev socket,id=console,path=/run/scuro/vms/imported/console.sock,server=on,wait=off,logfile=/var/log/scuro/imported.console -serial chardev:console"
	if s := strings.Join(a, " "); !strings.Contains(s, want) {
		t.Errorf("argv missing %q\n%s", want, s)
	}
	c.ConsoleSocket = "/run/x,server=off/console.sock"
	if _, err := c.Argv(); err == nil {
		t.Error("a comma in the console socket path was accepted")
	}
}
