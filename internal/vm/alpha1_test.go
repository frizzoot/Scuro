package vm

import (
	"os"
	"strings"
	"testing"
)

// alpha1Configs has one VM of each kind that v0.1.0-alpha.1 can start on
// x86-64. Paths and values are made up.
func alpha1Configs() map[string]*Config {
	hash := func(s string) string { return strings.Repeat(s, 32) }
	image := func(name string) *Config {
		return &Config{
			Arch: "amd64", QEMU: "/usr/bin/qemu-system-x86_64", Name: name, CID: 10000, VCPUs: 2, MemoryMiB: 2048,
			Kernel: "/var/lib/scuro/images/.pins/vm-1/vmlinuz", RootImage: "/var/lib/scuro/images/.pins/vm-1/root.raw",
			Verity:       Verity{DataBlocks: 51200, RootHash: hash("ab"), Salt: hash("cd")},
			QMPSocket:    "/run/scuro/vms/" + name + "/qmp.sock",
			ConsoleLog:   "/var/log/scuro/" + name + ".console",
			TrustKey:     "mldsa65." + strings.Repeat("A", 43),
			KernelSHA256: hash("ef"),
		}
	}
	disk := func(name string) *Config {
		c := image(name)
		c.Kernel, c.RootImage, c.Verity, c.TrustKey, c.KernelSHA256 = "", "", Verity{}, "", ""
		c.Disk = "/var/lib/scuro/disks/" + name + "/disk.raw"
		return c
	}
	volume := func(name, mount, h string) Volume {
		return Volume{Name: name, Mount: mount, File: "/var/lib/scuro/volumes/" + name + "/root.raw",
			Verity: Verity{DataBlocks: 1024, RootHash: hash(h), Salt: hash("78")}}
	}
	const gpu, gpuAudio = "0000:01:00.0", "0000:01:00.1"

	small := image("small")
	small.VCPUs, small.MemoryMiB = 1, 256

	scratch := image("scratch")
	scratch.Scratch = "/var/lib/scuro/vms/scratch/scratch.raw"
	scratch.TPMSocket = "/run/scuro/vms/scratch/tpm.sock"

	debian := image("debian") // the supplied Debian policy
	debian.Scratch = "/var/lib/scuro/vms/debian/scratch.raw"
	debian.Vault = "/var/lib/scuro/vaults/debian/vault.raw"
	debian.TPMSocket, debian.TPMRequired = "/run/scuro/vms/debian/tpm.sock", true
	debian.PeerDisk = "/run/scuro/vms/debian/peer.raw"

	upgrade := *debian
	upgrade.UpgradeDisk = "/run/scuro/vms/debian/upgrade.raw"

	plain := image("plain")
	plain.Scratch, plain.ScratchPlain = "/var/lib/scuro/vms/plain/scratch.raw", true
	plain.Vault, plain.VaultPlain = "/var/lib/scuro/vaults/plain/vault.raw", true

	data := image("data")
	data.Scratch = "/var/lib/scuro/vms/data/scratch.raw"
	data.Volumes = []Volume{volume("model", "/models", "12"), volume("set", "/data", "34")}

	oneGPU := image("gpu")
	oneGPU.Scratch = "/var/lib/scuro/vms/gpu/scratch.raw"
	oneGPU.Vault = "/var/lib/scuro/vaults/gpu/vault.raw"
	oneGPU.TPMSocket = "/run/scuro/vms/gpu/tpm.sock"
	oneGPU.Volumes = []Volume{volume("model", "/models", "12"), volume("nvidia-driver", "/driver", "56")}
	oneGPU.GPUs, oneGPU.VRAMWipe = []string{gpuAudio, gpu}, "first,exit"

	twoGPUs := image("gpus")
	twoGPUs.Volumes = []Volume{volume("nvidia-driver", "/driver", "56")}
	twoGPUs.GPUs, twoGPUs.VRAMWipe = []string{"0000:02:00.0", gpu}, "off"

	bios := disk("bios")
	bios.ConsoleSocket = "/run/scuro/vms/bios/console.sock"

	uefi := disk("uefi")
	uefi.DiskBus = DiskSATA
	uefi.UEFICode, uefi.UEFIVars = "/usr/share/OVMF/OVMF_CODE_4M.fd", "/var/lib/scuro/disks/uefi/vars.fd"
	uefi.TPMSocket = "/run/scuro/vms/uefi/tpm.sock"

	nvme := disk("nvme")
	nvme.DiskBus = DiskNVMe
	nvme.AgentConfig, nvme.PeerDisk = "/run/scuro/vms/nvme/agent.conf", "/run/scuro/vms/nvme/peer.raw"
	nvme.GPUs = []string{gpu, gpuAudio}

	return map[string]*Config{
		"image, smallest":                      small,
		"image, scratch and TPM":               scratch,
		"image, vault, TPM and peer disk":      debian,
		"image, vault upgrade":                 &upgrade,
		"image, plain scratch and vault":       plain,
		"image, data volumes":                  data,
		"image, GPU with sound, all volumes":   oneGPU,
		"image, two GPUs":                      twoGPUs,
		"disk, BIOS and console socket":        bios,
		"disk, UEFI, SATA and TPM":             uefi,
		"disk, NVMe, agent, peer disk and GPU": nvme,
	}
}

// TestX86BootMatchesAlpha1 compares every QEMU argument and the kernel command
// line of x86-64 guests with a copy from v0.1.0-alpha.1.
//
// An encrypted vault is sealed to the kernel command line: one other word, and
// no vault of an earlier release opens. Do not replace testdata/alpha1.txt to
// make this test pass. A wanted change to the command line needs a way to
// upgrade existing vaults first. A wanted change to the other arguments gets
// its own line in the changelog, and the new text here.
func TestX86BootMatchesAlpha1(t *testing.T) {
	data, err := os.ReadFile("testdata/alpha1.txt")
	if err != nil {
		t.Fatal(err)
	}
	saved := map[string]string{}
	for _, part := range strings.Split(string(data), "\n\n") {
		name, args, ok := strings.Cut(strings.TrimSpace(part), "\n")
		if strings.HasPrefix(name, "# ") {
			continue
		}
		name, header := strings.CutPrefix(name, "== ")
		if !ok || !header || saved[name] != "" {
			t.Fatalf("testdata/alpha1.txt: unexpected part %q", name)
		}
		saved[name] = args
	}
	configs := alpha1Configs()
	if len(saved) != len(configs) {
		t.Errorf("%d saved VMs, want %d", len(saved), len(configs))
	}
	for name, c := range configs {
		argv, err := c.Argv()
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		got, want := argv, strings.Split(saved[name], "\n")
		for i := range max(len(got), len(want)) {
			var g, w string
			if i < len(got) {
				g = got[i]
			}
			if i < len(want) {
				w = want[i]
			}
			if g != w {
				t.Errorf("%s: argument %d differs from v0.1.0-alpha.1\n got %q\nwant %q", name, i, g, w)
				break
			}
		}
	}
}
