package helper

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync"
	"syscall"
	"time"

	"scuro/internal/channelkey"
	"scuro/internal/chansec"
	"scuro/internal/gpu"
	"scuro/internal/helperipc"
	"scuro/internal/imagepublish"
	"scuro/internal/imagework"
	"scuro/internal/kernelstore"
	"scuro/internal/policy"
	"scuro/internal/sandbox"
	"scuro/internal/vaultbackup"
	"scuro/internal/vaultformat"
	"scuro/internal/vm"
)

func (s *Server) start(req helperipc.Request) (info helperipc.VMInfo, err error) {
	policyText, image, trustKey := req.Policy, req.Image, req.TrustKey
	owner, upgrade, upgradeID := req.Owner, req.VaultUpgrade, req.UpgradeID
	if err := helperipc.HostChange(); err != nil {
		return info, fmt.Errorf("helper: %w", err)
	}
	switch upgrade {
	case "", vaultformat.UpgradeMeasure, vaultformat.UpgradeReseal, helperipc.VaultRecoverBoot, helperipc.VaultBootPrevious:
	default:
		return info, fmt.Errorf("helper: unknown vault upgrade step %q", upgrade)
	}
	recovery := upgrade == helperipc.VaultRecoverBoot
	if upgradeID != "" && upgrade != vaultformat.UpgradeReseal {
		return info, errors.New("helper: an upgrade approval only applies to resealing")
	}
	if req.RecoveryKernelSHA != "" && (!recovery || !knownBootDigest("sha256:"+req.RecoveryKernelSHA)) {
		return info, errors.New("helper: invalid vault recovery kernel hash")
	}
	p, err := policy.Parse([]byte(policyText))
	if err != nil {
		return info, err
	}
	if err := vm.Supported(p, false); err != nil {
		return info, fmt.Errorf("helper: %w", err)
	}
	if err := s.resolveGPU(p); err != nil {
		return info, err
	}
	if err := s.checkFit(p, owner); err != nil {
		return info, err
	}
	// Refuse early, before the image is read. reserveStart checks again under
	// the lock that adds this VM.
	s.mu.Lock()
	err = s.checkLimits(p)
	s.mu.Unlock()
	if err != nil {
		return info, err
	}
	// The key goes on the kernel command line, so only accept exactly one
	// well-formed key: nothing else can ride along into the guest's cmdline.
	if trustKey != "" {
		if _, err := chansec.DecodePin(trustKey); err != nil {
			return info, fmt.Errorf("helper: bad trust key: %w", err)
		}
	}
	if err := s.checkTrustKey(p, trustKey); err != nil {
		return info, err
	}
	// Keys are read on every start, so adding or revoking one needs no restart.
	keys, err := LoadTrustedKeys(s.cfg.ImageKeysDir, s.cfg.requireRoot())
	if err != nil {
		return info, err
	}
	imageLock, err := imagepublish.Lock(s.cfg.ImagesDir, image, false, s.cfg.requireRoot())
	if err != nil {
		return info, err
	}
	defer imageLock.Close()
	maintenance := recovery || upgrade == vaultformat.UpgradeMeasure || upgrade == vaultformat.UpgradeReseal
	previous := upgrade == helperipc.VaultBootPrevious
	var upMeta *vaultMeta
	var boot *vaultbackup.Boot
	if maintenance {
		if p.Resources.VaultMiB == 0 || p.Resources.VaultSeal != "" {
			return info, fmt.Errorf("helper: the policy of %s has no sealed vault to upgrade", p.Name)
		}
		if recovery {
			upMeta, err = s.vaultRecoveryMeta(p.Name, owner)
		} else {
			upMeta, err = s.vaultUpgradeMeta(p.Name, image, upgrade, owner)
		}
		if err != nil {
			return info, err
		}
	}
	switch upgrade {
	case vaultformat.UpgradeReseal:
		if upgradeID != "" && upMeta.Pending.id() != upgradeID {
			return info, errors.New("helper: the measured target changed. Plan the upgrade again")
		}
		boot = upMeta.Boot
	case "", helperipc.VaultBootPrevious:
		if boot, err = s.vaultBootForStart(p, image, owner, previous); err != nil {
			return info, err
		}
	}
	s.pinUse.RLock()
	pinned := sync.OnceFunc(s.pinUse.RUnlock)
	defer pinned()
	var img *Image
	if boot != nil {
		img, err = s.loadVaultBootImage(image, boot.ManifestDigest, keys)
	} else if recovery && len(p.Image.Digests) != 0 {
		if len(p.Image.Digests) != 1 {
			return info, errors.New("helper: vault boot recovery needs one exact signed image digest")
		}
		img, err = s.loadVaultBootImage(image, p.Image.Digests[0], keys)
	} else {
		img, err = LoadImage(s.cfg.ImagesDir, image, s.cfg.requireRoot(), keys)
	}
	if err != nil {
		return info, err
	}
	if err := CheckNeeds(image, img.Needs, p); err != nil {
		return info, fmt.Errorf("helper: %w", err)
	}
	if img.Disk != nil {
		if err := vm.Supported(p, true); err != nil {
			return info, fmt.Errorf("helper: %w", err)
		}
	}
	if maintenance && img.Disk != nil {
		return info, errors.New("helper: imported disk images have no vault to upgrade")
	}
	var pin *imagework.Dir
	if img.Disk == nil {
		pin, err = pinNativeImage(s.cfg.ImagesDir, image, filepath.Join(s.cgParent, "vm-"+p.Name), img, s.cfg.requireRoot())
		if err != nil {
			return info, err
		}
		defer func() {
			if err != nil {
				s.releaseImagePin(pin)
			}
		}()
	}
	pinned()
	// After the pin: it keeps the image's own files, and the store keeps
	// the selected kernel's generation.
	kernelSHA, driverVolume := boot.Parts()
	if recovery && req.RecoveryKernelSHA != "" {
		if p.Boot.Kernel == "" {
			return info, errors.New("helper: recovery kernel hash requires boot.kernel in the policy")
		}
		kernelSHA = req.RecoveryKernelSHA
	}
	if err = s.pickKernel(img, p, kernelSHA); err != nil {
		return info, err
	}
	minRel, err := s.checkBootRelease(p, image, img, boot != nil && !previous, upgrade == vaultformat.UpgradeReseal)
	if err != nil {
		return info, err
	}
	if img.Release < minRel {
		s.log.Warn("starting an older image release: rollback protection is off", "image", image, "release", img.Release, "min_release", minRel)
	}
	if img.Disk != nil {
		if err := checkDiskPolicy(p, img.Disk); err != nil {
			return info, err
		}
	}
	var vols []vm.Volume
	autoDriver := ""
	for _, pv := range p.Volumes {
		v, err := LoadVolume(s.cfg.VolumesDir, pv.Name, pv.Mount, s.cfg.requireRoot(), keys)
		if err != nil {
			return info, err
		}
		vols = append(vols, *v)
	}
	if p.GPU.Driver != "" {
		v, err := s.startDriver(p, img, driverVolume, keys)
		if err != nil {
			return info, err
		}
		if p.GPU.Driver == DriverAuto {
			s.log.Info("GPU driver chosen", "vm", p.Name, "volume", v.Name)
			autoDriver = v.Name
		}
		vols = append(vols, *v)
	}
	if !img.Tier.AtLeast(p.Image.MinTier) {
		return info, fmt.Errorf("helper: image tier %s is below the policy minimum %s", img.Tier, p.Image.MinTier)
	}
	if img.Disk == nil && img.Tier != policy.TierNative {
		return info, errors.New("helper: only native images and imported disk images are supported in this build")
	}

	var tp tpmPlan
	if img.Disk != nil {
		tp, err = s.planDiskTPM(p)
	} else {
		tp, err = s.planTPM(p, trustKey != "")
	}
	if err != nil {
		return info, err
	}
	if tp.why != "" {
		s.log.Warn("starting without a virtual TPM (no measured boot): "+tp.why, "name", p.Name)
	}
	if err := checkVaultTPM(p, tp); err != nil {
		return info, err
	}

	if req.Reattach == helperipc.ReattachDisk && img.Disk == nil {
		return info, fmt.Errorf("helper: %s is not an imported disk image, so it cannot use the kept disk of %s", image, p.Name)
	}
	r, err := s.reserveStart(p, owner, req.RequireNewVault, req.Reattach)
	if err != nil {
		return info, err
	}
	r.imagePin = pin
	// Other requests already see r: change what they read under the lock.
	record := func(change func()) {
		s.mu.Lock()
		defer s.mu.Unlock()
		change()
	}
	// Keep the image lock through activation, including the rollback floor
	// update. A publisher cannot replace the image during a paused launch.
	kernel := kernelVersion(img.Kernel)
	record(func() {
		r.info.Image = image
		r.info.Release = img.Release
		r.info.Kernel = kernel
		if img.Disk == nil {
			r.info.Manifest, r.info.KernelSHA256, r.info.Driver = img.ManifestDigest, img.KernelSHA256, autoDriver
		}
		r.ownerLogin = img.Disk == nil && img.Needs.Vault && img.Needs.Login
		r.info.PreviousBoot = previous
		r.imageDigest = img.ManifestDigest
		r.rollbackMode = p.Image.RollbackProtection
	})
	// From here on, undo everything on failure.
	if err = s.guardUID(r); err != nil {
		s.releaseReservation(r, true, false)
		return info, fmt.Errorf("could not retain the VM UID guard: %w", err)
	}
	var cleanups []func() error
	var gpuCleanupErr, cgroupCleanupErr error
	rollback := true
	defer func() {
		if err != nil && rollback {
			var cleanupErr error
			for i := len(cleanups) - 1; i >= 0; i-- {
				cleanupErr = errors.Join(cleanupErr, cleanups[i]())
			}
			s.finishReservation(r, cleanupErr, gpuCleanupErr)
			if cleanupErr != nil || gpuCleanupErr != nil {
				err = fmt.Errorf("%w. Setup cleanup incomplete, inspect the helper journal: %v", err, errors.Join(cleanupErr, gpuCleanupErr))
			}
		}
	}()

	uid := r.uid

	var wipe string
	if len(p.GPU.Devices) > 0 {
		var vendors []string
		for _, a := range p.GPU.Devices {
			d, derr := s.cfg.Sysfs.Info(a)
			if derr != nil {
				err = derr
				return info, err
			}
			vendors = append(vendors, d.Vendor)
		}
		if err = wipeSupportError(p.GPU.VRAMWipe, s.cfg.AllowNoVRAMWipe, vendors, p.GPU.Devices); err != nil {
			return info, err
		}
		marks := dirtyMarks{dir: s.cfg.VRAMDirtyDir, requireRoot: s.cfg.requireRoot()}
		wipe = vramWipeMode(p.GPU.VRAMWipe, s.cfg.AllowNoVRAMWipe)
		if wipe == wipeOff {
			s.log.Warn("starting a GPU VM with the VRAM wipe off: its data stays in GPU memory for the next owner of the card", "name", p.Name)
		}
		rep := s.cfg.Sysfs.Preflight(p.GPU.Devices)
		if !rep.OK() {
			return info, fmt.Errorf("helper: GPU preflight failed: %v", rep.Problems)
		}
		if _, err = s.cfg.Sysfs.Bind(p.GPU.Devices); err != nil {
			var bindErr *gpu.BindError
			if !errors.As(err, &bindErr) || bindErr.MayHaveChanged {
				gpuCleanupErr = err
			}
			return info, err
		}
		cleanups = append(cleanups, func() error {
			if cgroupCleanupErr != nil {
				gpuCleanupErr = fmt.Errorf("GPU release requires an empty cgroup: %w", cgroupCleanupErr)
			} else {
				gpuCleanupErr = s.releaseGPUs(p.GPU.Devices)
			}
			return nil
		})
		// Track VRAM before the guest can use it, after bind has succeeded.
		if err = marks.Set(p.GPU.Devices); err != nil {
			return info, fmt.Errorf("helper: cannot track GPU memory state: %w", err)
		}
		groups := map[int]bool{}
		for _, d := range rep.Devices {
			groups[d.Group] = true
		}
		for g := range groups {
			node := filepath.Join(s.cfg.DevVFIO, strconv.Itoa(g))
			if err = os.Chown(node, uid, uid); err != nil {
				return info, err
			}
			r.vfio = append(r.vfio, node)
			cleanups = append(cleanups, func() error { return ignoreMissing(os.Chown(node, 0, 0)) })
		}
	}

	r.runDir = filepath.Join(s.cfg.RunDir, p.Name)
	if err = mkdirOwned(r.runDir, uid); err != nil {
		return info, err
	}
	cleanups = append(cleanups, func() error { return os.RemoveAll(r.runDir) })
	r.qmp = filepath.Join(r.runDir, "qmp.sock")

	var peerDisk string
	if img.Disk != nil && img.Disk.Agent == AgentNone {
		record(func() { r.info.NoAgent = true })
		s.log.Warn("this image has no Scuro agent: no secure channel, health report, network or clean stop through the guest; stopping presses the power button", "vm", p.Name, "image", image)
	} else if p.Network.EndToEndOn() {
		peerDisk = filepath.Join(r.runDir, "peer.img")
		var key channelkey.PublicKey
		if key, err = s.writePeerDisk(peerDisk, p.Name, uid); err != nil {
			return info, fmt.Errorf("helper: end-to-end identity: %w", err)
		}
		record(func() { r.e2eKey, r.info.EndToEnd = key, helperipc.EndToEndOn })
	} else {
		s.log.Warn("VM-to-VM streams are NOT encrypted end to end: the router can read them", "vm", p.Name)
	}

	if p.Resources.ScratchMiB > 0 {
		dir := filepath.Join(s.cfg.StateDir, p.Name)
		if err = mkdirOwned(dir, uid); err != nil {
			return info, err
		}
		cleanups = append(cleanups, func() error { return os.RemoveAll(dir) })
		r.scratch = filepath.Join(dir, "scratch.raw")
		if err = createOwned(r.scratch, uid, int64(p.Resources.ScratchMiB)<<20); err != nil {
			return info, err
		}
		scratch := helperipc.ScratchEncrypted
		if !p.Resources.ScratchEncrypted(s.cfg.NoScratchEncryption) {
			scratch = helperipc.ScratchPlain
			s.log.Warn("scratch disk is NOT encrypted: guest data reaches the host disk in plain text", "vm", p.Name,
				"policy", p.Resources.ScratchEncryption, "host_opt_out", s.cfg.NoScratchEncryption)
		}
		record(func() { r.info.Scratch = scratch })
	}

	if p.Resources.VaultMiB > 0 {
		vaultPolicy := p
		if previous || upgrade == vaultformat.UpgradeReseal || recovery {
			m, readErr := readVaultMeta(s.vaultDir(p.Name))
			if readErr != nil {
				return info, readErr
			}
			copy := *p
			copy.Resources.VaultMiB = m.MiB // keep the existing disk, even if the target grew it
			vaultPolicy = &copy
		}
		var vault *vaultPlan
		if vault, err = s.prepareVault(vaultPolicy, uid, owner, &cleanups); err != nil {
			return info, err
		}
		record(func() { r.vault, r.info.VaultID = vault, vault.id })
	}

	if img.Disk != nil {
		if r.disk, err = s.prepareDisk(p, image, img, uid, owner, &cleanups); err != nil {
			return info, err
		}
	}

	// 0711: QEMU (as the VM uid) must traverse the directory to open its
	// own console file, but must not list or read other VMs' logs.
	if err = os.MkdirAll(s.cfg.LogDir, 0o711); err != nil {
		return info, err
	}
	console := filepath.Join(s.cfg.LogDir, p.Name+consoleExt)
	os.Remove(console)
	os.Remove(filepath.Join(s.cfg.LogDir, p.Name+qemuLogExt))
	// The old logs are gone before the new owner may read.
	if err = s.recordLogOwner(p.Name, owner); err != nil {
		return info, err
	}
	if err = createOwned(console, uid, 0); err != nil {
		return info, err
	}
	// The log is still empty here, and that matters: see consoleFollow.
	record(func() { r.console, s.consoles[p.Name] = console, consoleBoot{r.info.Instance, owner} })
	cleanups = append(cleanups, func() error { return ignoreMissing(os.Lchown(console, 0, 0)) })
	stderr, err := os.OpenFile(filepath.Join(s.cfg.LogDir, p.Name+qemuLogExt), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o640)
	if err != nil {
		return info, err
	}
	defer stderr.Close()

	cfg := vm.Config{
		QEMU: s.cfg.QEMU, CID: r.info.CID, Kernel: img.Kernel, RootImage: img.Root, Verity: img.Verity,
		Vault: vaultPath(r.vault), VaultPlain: r.vault != nil && !r.vault.sealed,
		Scratch: r.scratch, ScratchPlain: r.info.Scratch == helperipc.ScratchPlain, Volumes: vols, QMPSocket: r.qmp, ConsoleLog: console,
		TrustKey: trustKey, VRAMWipe: wipe, TPMRequired: tp.required, KernelSHA256: img.KernelSHA256,
		PeerDisk: peerDisk,
	}
	if img.Disk != nil {
		cfg.Kernel, cfg.RootImage, cfg.Verity, cfg.TrustKey, cfg.KernelSHA256, cfg.VRAMWipe = "", "", vm.Verity{}, "", "", ""
		cfg.Disk, cfg.DiskBus = r.disk.raw, img.Disk.Bus
		if r.disk.uefi {
			cfg.UEFICode, cfg.UEFIVars = s.cfg.OVMFCode, r.disk.vars
		}
		if img.Disk.Agent == AgentInstalled {
			// No kernel command line here: the agent reads its settings from fw_cfg.
			cfg.AgentConfig = filepath.Join(r.runDir, "agent.conf")
			if err = writeAgentSettings(cfg.AgentConfig, agentSettings(trustKey, peerDisk != ""), uid); err != nil {
				return info, fmt.Errorf("helper: agent settings: %w", err)
			}
		}
	}
	if !r.info.NoAgent {
		record(func() { r.trustKey = trustKey })
	}
	r.cg, err = newCgroup(s.cgParent, p.Name, p.Resources.VCPUs, p.Resources.MemoryMiB, 0)
	if err != nil {
		return info, err
	}
	cleanups = append(cleanups, func() error {
		cgroupCleanupErr = r.cg.cleanup()
		return cgroupCleanupErr
	})
	cgf, err := r.cg.open()
	if err != nil {
		return info, err
	}
	defer cgf.Close()
	if tp.on {
		persist := ""
		if r.vault != nil && r.vault.sealed {
			persist = r.vault.tpmState // the vault's key is sealed to this TPM: it must outlive the VM
			if recovery {
				persist, err = recoveryTPMState(persist, r.runDir, uid)
				if err != nil {
					return info, err
				}
			}
		}
		sock, terr := s.startTPM(r, uid, int(cgf.Fd()), stderr, persist)
		switch {
		case terr == nil:
			cfg.TPMSocket = sock
			record(func() { r.info.TPM = helperipc.TPMAttached })
		case tp.required || (r.vault != nil && r.vault.sealed):
			err = terr
			return info, err
		default:
			// Optional: start unmeasured rather than not at all, and say why.
			s.log.Warn("starting without a virtual TPM (no measured boot): "+terr.Error(), "name", p.Name)
		}
	}
	cfg.FromPolicy(p)
	switch upgrade {
	case helperipc.VaultRecoverBoot:
		if r.vault.initializing || recordedVaultBoot(r.vault.recorded) || r.vault.pending != nil {
			return info, errors.New("helper: the vault changed before the recovery boot")
		}
		if cfg.Vault, err = recoveryVaultHeader(r.vault.raw, r.runDir, uid); err != nil {
			return info, err
		}
		target := make([]byte, 32)
		if _, err := rand.Read(target); err != nil {
			return info, err
		}
		r.vault.upgrade = upgrade
		r.vault.newBoot = vaultbackup.NewBoot(image, img.ManifestDigest, vaultformat.StableCmdline(cfg.KernelCmdline()))
		r.vault.recoveryDisk = cfg.Vault
		r.vault.recoveryTarget = hex.EncodeToString(target)
		cfg.UpgradeDisk, err = writeUpgradeDisk(r.vault, vaultformat.Upgrade{Mode: vaultformat.UpgradeReseal, Target: r.vault.recoveryTarget}, uid)
	case vaultformat.UpgradeMeasure:
		boot := vaultbackup.NewBoot(image, img.ManifestDigest, vaultformat.StableCmdline(cfg.KernelCmdline()))
		if r.vault.recorded == nil {
			return info, errors.New("helper: the original boot record is unavailable")
		}
		if *r.vault.recorded == *boot {
			err = fmt.Errorf("helper: the vault of %s already opens for this image and these settings. There is nothing to upgrade", p.Name)
			return info, err
		}
		r.vault.upgrade, r.vault.newBoot = upgrade, boot
		cfg.UpgradeDisk, err = writeUpgradeDisk(r.vault, vaultformat.Upgrade{Mode: upgrade}, uid)
	case vaultformat.UpgradeReseal:
		// Exactly the recorded boot, or its agent could not open the key.
		if r.vault.pending == nil || *r.vault.pending != *upMeta.Pending {
			return info, errors.New("helper: the measured target changed. Plan the upgrade again")
		}
		r.vault.pending = nil
		if err = checkVaultBoot(p.Name, r.vault, cfg.KernelCmdline(), img.ManifestDigest); err != nil {
			return info, err
		}
		r.vault.upgrade = upgrade
		cfg.UpgradeDisk, err = writeUpgradeDisk(r.vault, vaultformat.Upgrade{Mode: upgrade, Target: upMeta.Pending.Target}, uid)
	case helperipc.VaultBootPrevious:
		r.vault.pending = nil
		err = checkVaultBoot(p.Name, r.vault, cfg.KernelCmdline(), img.ManifestDigest)
	default:
		err = checkVaultBoot(p.Name, r.vault, cfg.KernelCmdline(), img.ManifestDigest)
	}
	if cfg.UpgradeDisk != "" {
		disk := cfg.UpgradeDisk
		cleanups = append(cleanups, func() error { return ignoreMissing(os.Remove(disk)) })
	}
	if err != nil {
		return info, err
	}
	if img.Disk != nil {
		// A guest with its own OS has a login prompt on the serial port.
		r.consoleSock = filepath.Join(r.runDir, "console.sock")
		record(func() { r.info.Console = true })
		cfg.ConsoleSocket = r.consoleSock
	}
	var spec *sandbox.Spec
	if s.cfg.SandboxQEMU {
		spec = s.sandboxSpec(&cfg, r, uid)
	}
	argv, err := cfg.Argv()
	if err != nil {
		return info, err
	}
	advanceFloor := !maintenance && img.Release > minRel
	if advanceFloor {
		// Ensure QEMU finished setup before changing durable rollback state.
		// The guest must not run until the new floor has been recorded.
		argv = append(argv, "-S")
	}

	// Opened here and not by QEMU: see vm.VsockFD.
	vsockDev, err := os.OpenFile(s.cfg.DevVsock, os.O_RDWR, 0)
	if err != nil {
		return info, fmt.Errorf("helper: cannot open the vsock device (is vhost_vsock loaded?): %w", err)
	}
	defer vsockDev.Close()

	cmd := &exec.Cmd{
		Path:   argv[0],
		Args:   argv,
		Env:    []string{},
		Dir:    r.runDir,
		Stderr: stderr,
		// The first extra file becomes descriptor 3, which is vm.VsockFD.
		ExtraFiles: []*os.File{vsockDev},
		SysProcAttr: &syscall.SysProcAttr{
			Credential:  &syscall.Credential{Uid: uint32(uid), Gid: uint32(uid), Groups: []uint32{uint32(s.cfg.KVMGid)}},
			Setsid:      true,
			Pdeathsig:   syscall.SIGKILL,
			UseCgroupFD: true,
			CgroupFD:    int(cgf.Fd()),
		},
	}
	if spec != nil {
		// The launcher starts as root in new namespaces, builds QEMU's
		// root, then drops to the VM uid itself before exec'ing QEMU.
		spec.Argv = argv
		var sc *exec.Cmd
		if sc, err = sandbox.Command(spec); err != nil {
			return info, err
		}
		cmd.Path, cmd.Args = sc.Path, sc.Args
		cmd.SysProcAttr.Credential = nil
		cmd.SysProcAttr.Cloneflags = sc.SysProcAttr.Cloneflags
	}
	// Measuring or resealing a vault must not advance the host's image floor.
	if !maintenance {
		if err = s.applyVaultGrowth(p.Name, r.vault, &cleanups); err != nil {
			return info, err
		}
	}
	if r.vault != nil && r.vault.initializing {
		boot := vaultbackup.NewBoot(image, img.ManifestDigest, vaultformat.StableCmdline(cfg.KernelCmdline()))
		if err = recordInitialVaultBoot(r.vault, boot); err != nil {
			return info, fmt.Errorf("helper: cannot save the initial vault boot: %w", err)
		}
	}
	if err = cmd.Start(); err != nil {
		return info, fmt.Errorf("helper: starting qemu: %w", err)
	}
	if advanceFloor {
		defer func() {
			if rollback {
				cmd.Process.Kill()
				cmd.Wait()
			}
		}()
		if err = waitForQMP(r.qmp, uid, 10*time.Second); err != nil {
			return info, fmt.Errorf("helper: QEMU did not reach the pre-boot pause: %w", err)
		}
		if err := RaiseMinRelease(s.cfg.MinReleaseDir, image, img.Release, s.cfg.requireRoot()); err != nil {
			if rerr := releaseRecordError(image, p.Image.RollbackProtection, err); rerr != nil {
				return info, rerr
			}
			s.log.Warn("could not record the image release", "image", image, "release", img.Release, "err", err)
		}
		// A lost cont reply can mean the guest already ran. Preserve new
		// persistent disks and growth once the command might be delivered.
		rollback = false
		if err = qmpRun(r.qmp, uid, "cont", 5*time.Second); err != nil {
			cmd.Process.Kill()
			r.cmd = cmd
			// The outer error defer still owns the image pin in this path.
			r.imagePin = nil
			s.reap(r, p.GPU.Devices)
			return info, fmt.Errorf("helper: QEMU resume was not confirmed after recording release %d. Retry the same image release after checking its QEMU log: %w", img.Release, err)
		}
	}
	r.cmd = cmd
	s.mu.Lock()
	r.info.PID = cmd.Process.Pid
	r.info.Started = time.Now().Unix()
	r.ready = true
	info = r.info
	s.mu.Unlock()
	s.log.Info("vm started", "name", p.Name, "cid", info.CID, "pid", info.PID, "uid", uid, "qemu_sandbox", spec != nil, "tpm", tp.on)

	go s.reap(r, p.GPU.Devices)
	return info, nil
}

// reap waits for QEMU to exit and releases everything the VM held.
func (s *Server) reap(r *running, gpus []string) {
	if r.imagePin != nil {
		defer s.releaseImagePin(r.imagePin)
	}
	err := r.cmd.Wait()
	s.log.Info("vm exited", "name", s.nameOf(r), "err", err)
	// A failed device reset quarantines the card. Cleanup of unrelated
	// resources still runs, and any failed UID cleanup retains the slot.
	cleanupErr := r.cg.cleanup()
	var gpuErr error
	if len(gpus) > 0 {
		if cleanupErr == nil {
			gpuErr = s.releaseGPUs(gpus)
		} else {
			gpuErr = fmt.Errorf("GPU release requires an empty cgroup: %w", cleanupErr)
		}
		if gpuErr != nil {
			s.log.Error("GPU release failed; card quarantined", "name", s.nameOf(r), "err", gpuErr)
		}
	}
	for _, n := range r.vfio {
		if err := os.Chown(n, 0, 0); !errors.Is(err, os.ErrNotExist) {
			cleanupErr = errors.Join(cleanupErr, err)
		}
	}
	if r.console != "" {
		// What the VM wrote since the last check, or in a short life.
		s.shorten(r.console, filepath.Join(s.cfg.LogDir, s.nameOf(r)+qemuLogExt))
		cleanupErr = errors.Join(cleanupErr, ignoreMissing(os.Lchown(r.console, 0, 0)))
	}
	if r.vault != nil {
		if r.vault.upgrade != helperipc.VaultRecoverBoot || cleanupErr == nil {
			s.finishVaultUpgrade(r.vault)
		}
		if r.vault.upgrade != "" {
			cleanupErr = errors.Join(cleanupErr, ignoreMissing(os.Remove(filepath.Join(r.vault.dir, upgradeDiskName))))
		}
		// Everything of the VM is gone (the cgroup was killed above): take
		// the vault back, so no later VM with this uid can reach it.
		if err := r.vault.reclaim(); err != nil {
			cleanupErr = errors.Join(cleanupErr, err)
		}
	}
	cleanupErr = errors.Join(cleanupErr, os.RemoveAll(r.runDir))
	if r.disk != nil {
		if r.disk.ephemeral {
			// A fresh disk every run: nothing of this one is kept.
			if err := removeEphemeralDisk(r.disk.dir); err != nil {
				cleanupErr = errors.Join(cleanupErr, err)
			}
		} else if err := chownTree(r.disk.own(), 0); err != nil {
			cleanupErr = errors.Join(cleanupErr, err)
		}
	}
	if r.scratch != "" {
		cleanupErr = errors.Join(cleanupErr, os.RemoveAll(filepath.Dir(r.scratch)))
	}
	s.finishReservation(r, cleanupErr, gpuErr)
	close(r.done)
}

// releaseGPUs resets cards after a VM and gives them back to the host, except
// cards the operator handed over, which stay on vfio-pci for the next VM.
func (s *Server) releaseGPUs(addrs []string) error {
	h := handedCards{dir: s.cfg.HandedDir, requireRoot: s.cfg.requireRoot()}
	return s.cfg.Sysfs.ReleaseKeeping(addrs, h.Of(addrs))
}

// checkTrustKey keeps the VM's secure channel what its policy says, whatever
// the daemon asked for: the guest gets this helper's router key or, where the
// policy allows it, none.
func (s *Server) checkTrustKey(p *policy.Policy, key string) error {
	switch {
	case key == "" && p.Network.SecureChannel == policy.SecureRequired:
		return fmt.Errorf("helper: the policy of %s requires the secure channel, but the start has no router key", p.Name)
	case key == "":
		return nil
	case p.Network.SecureChannel == policy.SecureOff:
		return fmt.Errorf("helper: the policy of %s turns the secure channel off, but the start has a router key", p.Name)
	case s.routerKey == nil || key != chansec.EncodePin(s.routerKey.Public):
		return errors.New("helper: the start has the key of another router")
	}
	return nil
}

// kernelVersion reads the version of the kernel file at path, "" when there
// is none or it cannot be read.
func kernelVersion(path string) string {
	if path == "" {
		return ""
	}
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	v, err := kernelstore.Version(f)
	if err != nil {
		return ""
	}
	return v
}

// checkBootRelease keeps a normal start and its read-only preview in sync.
// Only the dedicated reseal boot may bypass the release floor.
func (s *Server) checkBootRelease(p *policy.Policy, image string, img *Image, sealed, reseal bool) (uint64, error) {
	if img.Disk == nil && len(p.Image.Digests) > 0 {
		matched := false
		for _, digest := range p.Image.Digests {
			matched = matched || digest == img.ManifestDigest
		}
		if !matched {
			return 0, fmt.Errorf("helper: the policy of %s pins other images than this one (its signed manifest digest is %s)", p.Name, img.ManifestDigest)
		}
	}
	minRel, err := ReadMinRelease(s.cfg.MinReleaseDir, image, s.cfg.requireRoot())
	if err != nil {
		return 0, err
	}
	// A reseal step boots the build the vault is sealed to, which is older
	// than the newest release once the new build has run. It is exempt from
	// the rollback check because it cannot run the workload: the vault
	// header says its agent obeys the upgrade disk (see vaultUpgradeMeta),
	// and that agent powers off after moving the key.
	if reseal {
		minRel = 0
	} else if err := RollbackCheck(image, img.Release, minRel, p.Image.RollbackProtection, s.cfg.AllowImageRollback); err != nil {
		if sealed && img.Release < minRel {
			return 0, fmt.Errorf("helper: the vault of %s is sealed to release %d of image %s, older than release %d already used on this host. Upgrade the vault first: scuro vault upgrade %s (add -policy FILE when no VM is saved for it)", p.Name, img.Release, image, minRel, p.Name)
		}
		return 0, err
	}
	return minRel, nil
}
