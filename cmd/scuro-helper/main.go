//go:build linux

// Command scuro-helper is Scuro's privileged helper. It runs as root under
// systemd (see packaging/systemd/scuro-helper.service) and serves only the
// daemon's uid. Keep this binary small: everything it links is attack
// surface with root privileges.
package main

import (
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"runtime"

	"scuro/internal/buildinfo"
	"scuro/internal/fit"
	"scuro/internal/gpu"
	"scuro/internal/helper"
	"scuro/internal/helperipc"
	"scuro/internal/kernelstore"
	"scuro/internal/limits"
	"scuro/internal/sandbox"
	"scuro/internal/trust"
	"scuro/internal/vm"
)

func main() {
	// The helper re-runs itself as the QEMU sandbox launcher; see package
	// sandbox. This must come before anything else touches the process.
	if len(os.Args) == 3 && os.Args[1] == sandbox.Arg {
		sandbox.Main(os.Args[2])
	}
	if len(os.Args) > 1 && os.Args[1] == "version" {
		if err := buildinfo.VersionCommand(os.Stdout, "scuro-helper", os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "inventory" {
		os.Exit(inventoryCommand(os.Args[2:]))
	}
	if len(os.Args) > 1 && os.Args[1] == "add-files" {
		if err := addFiles(os.Args[2:], os.Stdin); err != nil {
			fmt.Fprintln(os.Stderr, "scuro-helper:", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "verify-release" {
		if err := verifyRelease(os.Args[2:], os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, "scuro-helper:", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "trust-local" {
		if os.Geteuid() != 0 || len(os.Args) != 3 || os.Args[2] != os.Getenv("SUDO_USER") {
			fmt.Fprintln(os.Stderr, "scuro-helper: run scuro image trust-local as your regular user")
			os.Exit(1)
		}
		if err := helper.InstallLocalKey(os.Args[2], os.Stdin); err != nil {
			fmt.Fprintln(os.Stderr, "scuro-helper:", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "replace-key" {
		if os.Geteuid() != 0 || len(os.Args) != 2 {
			fmt.Fprintln(os.Stderr, "scuro-helper: run scuro image replace-key as your regular user")
			os.Exit(1)
		}
		if err := helper.ReplaceLocalKey(os.Stdin); err != nil {
			fmt.Fprintln(os.Stderr, "scuro-helper:", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "publish-image" {
		if err := publishImage(os.Args[2:], os.Stdin, os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, "scuro-helper:", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "keep-image" {
		if err := keepImage(os.Args[2:], os.Stdin, os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, "scuro-helper:", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "repair-disk-permissions" {
		if len(os.Args) != 2 || os.Geteuid() != 0 {
			fmt.Fprintln(os.Stderr, "scuro-helper: repair-disk-permissions requires root and accepts no arguments")
			os.Exit(1)
		}
		if err := helper.RepairDiskTemplatePermissions(helperipc.DefaultImagesDir); err != nil {
			fmt.Fprintln(os.Stderr, "scuro-helper:", err)
			os.Exit(1)
		}
		return
	}
	if err := vm.HostSupported(); err != nil {
		fmt.Fprintln(os.Stderr, "scuro-helper:", err)
		os.Exit(1)
	}
	qemu, _, _ := vm.QEMU(runtime.GOARCH)
	var cfg helper.Config
	flag.StringVar(&cfg.Socket, "socket", helperipc.DefaultSocket, "unix socket to listen on")
	flag.IntVar(&cfg.DaemonUID, "daemon-uid", -1, "uid of the scuro daemon (required)")
	flag.StringVar(&cfg.QEMU, "qemu", "/usr/bin/"+qemu, "QEMU binary")
	flag.StringVar(&cfg.ImagesDir, "images", helperipc.DefaultImagesDir, "root-owned images directory")
	flag.StringVar(&cfg.VolumesDir, "volumes", helperipc.DefaultVolumesDir, "root-owned data volumes directory")
	kernelsDir := flag.String("kernels", kernelstore.DefaultDir, "root-owned store of selected signed guest kernels (scuro kernel install)")
	kernelKeys := flag.String("kernel-keys", kernelstore.DefaultKeys, "root-owned directory of trusted kernel publisher keys (*.pub)")
	flag.StringVar(&cfg.ImageKeysDir, "image-keys", helperipc.DefaultImageKeysDir, "root-owned directory of trusted image signing keys (*.pub)")
	flag.StringVar(&cfg.MinReleaseDir, "min-release", helperipc.DefaultMinReleaseDir, "root-owned directory recording the newest release used of each image (rollback protection)")
	flag.BoolVar(&cfg.NoScratchEncryption, "insecure-no-scratch-encryption", false, "INSECURE: leave VM scratch disks unencrypted, unless a policy requires encryption")
	flag.BoolVar(&cfg.AllowImageRollback, "insecure-allow-image-rollback", false, "INSECURE: start older builds of an image than this host has already used, unless a policy requires rollback protection")
	flag.StringVar(&cfg.VRAMDirtyDir, "vram-dirty", "/var/lib/scuro/vram-dirty", "root-owned directory marking GPUs whose memory may hold a VM's data (VRAM wipe)")
	flag.StringVar(&cfg.HandedDir, "gpu-handed", "/run/scuro-gpu-taken", "root-owned directory with one file per GPU handed over to VMs one at a time (packaging/gpu-host.sh); such a card stays on vfio-pci when its VM ends")
	noFit := flag.Bool("no-fit-check", false, "do not refuse a VM whose memory or scratch disk clearly does not fit on the host now")
	flag.BoolVar(&cfg.AllowNoVRAMWipe, "insecure-no-vram-wipe", false, "INSECURE: do not wipe GPU memory when a VM ends, unless a policy requires the wipe")
	flag.StringVar(&cfg.PeerKeyPath, "peer-key", "/var/lib/scuro/peer-identity.key", "root-only file holding this host's peer identity key, made on first start (docs/peers.md); \"\": no peer identity")
	flag.StringVar(&cfg.LimitsFile, "limits-file", limits.Path, "root-owned file with the limits for all VMs together (scuro limits), read at each start; \"\": no limits")
	flag.StringVar(&cfg.PeersDir, "peers-dir", "/var/lib/scuro", "directory of peers.json, which only root can change (read-only to the helper; docs/peers.md); \"\": cross-host certificates disabled")
	flag.StringVar(&cfg.VaultDir, "vaults", helperipc.DefaultVaultDir, "persistent vault disks (docs/storage.md); they survive VM stops")
	flag.StringVar(&cfg.DiskDir, "disks", "/var/lib/scuro/disks", "own disks of VMs started from imported disk images (docs/import.md); they survive VM stops")
	flag.StringVar(&cfg.OVMFCode, "ovmf-code", "", "UEFI firmware for imported images that boot with UEFI (default: look for the distro's OVMF package)")
	flag.StringVar(&cfg.OVMFVars, "ovmf-vars", "", "empty UEFI variable store that goes with -ovmf-code")
	flag.StringVar(&cfg.StateDir, "state", "/var/lib/scuro/vms", "per-VM scratch disks")
	flag.StringVar(&cfg.RunDir, "run", "/run/scuro-helper/vms", "per-VM runtime sockets")
	flag.StringVar(&cfg.LogDir, "logs", "/var/log/scuro", "VM console logs")
	flag.IntVar(&cfg.UIDBase, "uid-base", 64000, "first per-VM uid")
	flag.IntVar(&cfg.KVMGid, "kvm-gid", -1, "gid owning /dev/kvm (required)")
	flag.IntVar(&cfg.MaxVMs, "max-vms", 16, "maximum concurrent VMs")
	flag.StringVar(&cfg.Swtpm, "swtpm", "/usr/bin/swtpm", "swtpm binary for virtual TPMs (VMs run unmeasured if it is missing)")
	flag.BoolVar(&cfg.NoTPM, "insecure-no-vtpm", false, "INSECURE: give VMs no virtual TPM (no measured boot), unless a policy requires one")
	noSandbox := flag.Bool("insecure-no-qemu-sandbox", false, "INSECURE: run QEMU without its namespace sandbox (it can then read the host filesystem)")
	flag.StringVar(&cfg.SandboxRoot, "sandbox-root", "/run/scuro-helper/sandbox-root", "empty directory the QEMU sandbox root is mounted on")
	cid := flag.Uint("cid-base", 1000, "first guest vsock CID")
	flag.Parse()
	kernels := kernelstore.New(*kernelsDir, *kernelKeys)
	cfg.SignedKernel = func(kind string) (string, string, error) {
		info, err := kernels.Current(kind)
		if err == nil {
			err = kernels.CheckHost(info)
		}
		if err != nil {
			return "", "", err
		}
		return info.Path, info.KernelSHA256, nil
	}
	cfg.RetainedKernel = func(kind, sha256 string) (string, error) {
		info, err := kernels.Retained(kind, sha256)
		if err == nil {
			err = kernels.CheckHost(info)
		}
		if err != nil {
			return "", err
		}
		return info.Path, nil
	}
	cfg.CIDBase = uint32(*cid)
	cfg.SandboxQEMU = !*noSandbox
	cfg.Sysfs = gpu.Sysfs("/sys")
	if !*noFit {
		cfg.Fit = fit.Current
	}
	cfg.CgroupRoot = "/sys/fs/cgroup"
	cfg.DevKVM = "/dev/kvm"
	cfg.DevVFIO = "/dev/vfio"
	cfg.DevVsock = "/dev/vhost-vsock"

	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	if os.Geteuid() != 0 {
		fatal(log, "scuro-helper must run as root")
	}
	if cfg.DaemonUID <= 0 || cfg.KVMGid <= 0 {
		fatal(log, "-daemon-uid and -kvm-gid are required and must not be root")
	}
	// swtpm is optional: without it (or if it is not safe to run as root's
	// child) VMs start unmeasured, and say so, unless a policy requires a TPM.
	if cfg.Swtpm != "" {
		if _, err := os.Stat(cfg.Swtpm); err != nil {
			log.Warn("swtpm not found; VMs get no virtual TPM (install package swtpm)", "path", cfg.Swtpm)
			cfg.Swtpm = ""
		} else if err := trust.CheckProgram(cfg.Swtpm, 0); err != nil {
			log.Warn("swtpm is not safe to run; VMs get no virtual TPM", "path", cfg.Swtpm, "err", err)
			cfg.Swtpm = ""
		}
	}
	if (cfg.OVMFCode == "") != (cfg.OVMFVars == "") {
		fatal(log, "-ovmf-code and -ovmf-vars go together")
	}
	for _, path := range []string{cfg.OVMFCode, cfg.OVMFVars} {
		if path == "" {
			continue
		}
		if err := trust.CheckFile(path, 0); err != nil {
			fatal(log, "the UEFI firmware is not safe to use: "+err.Error())
		}
	}
	if cfg.OVMFCode == "" {
		cfg.OVMFCode, cfg.OVMFVars = helper.FindOVMF()
		if cfg.OVMFCode != "" {
			if err := errors.Join(trust.CheckFile(cfg.OVMFCode, 0), trust.CheckFile(cfg.OVMFVars, 0)); err != nil {
				log.Warn("the UEFI firmware is not safe to use", "err", err)
				cfg.OVMFCode, cfg.OVMFVars = "", ""
			}
		}
	}
	if cfg.OVMFCode == "" {
		log.Warn("no OVMF firmware found; imported images that boot with UEFI will not start (install package ovmf, or edk2-ovmf on Fedora and Arch)")
	}
	s, err := helper.New(cfg, log)
	if err != nil {
		fatal(log, err.Error())
	}
	if cfg.NoTPM {
		log.Warn("INSECURE: virtual TPMs are off (-insecure-no-vtpm); VMs are not measured unless a policy requires a TPM")
	}
	if cfg.AllowImageRollback {
		log.Warn("INSECURE: image rollback protection is off (-insecure-allow-image-rollback); older image builds will start unless a policy requires protection")
	}
	if cfg.NoScratchEncryption {
		log.Warn("INSECURE: scratch disk encryption is off (-insecure-no-scratch-encryption); guest data reaches the host disk in plain text unless a policy requires encryption")
	}
	if cfg.AllowNoVRAMWipe {
		log.Warn("INSECURE: GPU memory is not wiped between VMs (-insecure-no-vram-wipe); the next owner of the card may read the previous VM's data unless a policy requires the wipe")
	}
	log.Info("scuro-helper listening", "socket", cfg.Socket, "daemon_uid", cfg.DaemonUID)
	if err := s.Serve(); err != nil {
		fatal(log, err.Error())
	}
}

func fatal(log *slog.Logger, msg string) {
	log.Error(msg)
	fmt.Fprintln(os.Stderr, "scuro-helper:", msg)
	os.Exit(1)
}
