package helper

import (
	"os"
	"path/filepath"
	"strconv"
	"syscall"

	"scuro/internal/sandbox"
	"scuro/internal/vm"
)

// kvmGid returns the group that lets a VM open the KVM device. All WSL2
// distributions share the files in /dev, and each gives the device to its own
// kvm group, so the group can change under a running host. The number can mean
// another group here. In the sandbox that is safe, because nothing else there
// belongs to a group of the host.
func kvmGid(dev string, configured int) int {
	st, err := os.Stat(dev)
	if err != nil || st.Mode()&os.ModeCharDevice == 0 || st.Mode().Perm()&0o060 != 0o060 {
		return configured
	}
	if sys, ok := st.Sys().(*syscall.Stat_t); ok && sys.Uid == 0 && sys.Gid != 0 {
		return int(sys.Gid)
	}
	return configured
}

// sandboxSpec moves every host path in c to its place inside the QEMU
// sandbox (see package sandbox) and returns the spec that puts the files
// there. The caller fills in Argv after building it from the updated c.
func (s *Server) sandboxSpec(c *vm.Config, r *running, uid int) *sandbox.Spec {
	sp := &sandbox.Spec{
		Root:    s.cfg.SandboxRoot,
		Devices: []string{"/dev/kvm"},
		Sysfs:   len(c.GPUs) > 0,
		UID:     uid,
		GID:     uid,
		Groups:  []int{kvmGid(s.cfg.DevKVM, s.cfg.KVMGid)},
	}
	ro := func(src, dst string) string {
		sp.Binds = append(sp.Binds, sandbox.Bind{Src: src, Dst: dst})
		return dst
	}
	rw := func(src, dst string) string {
		sp.Binds = append(sp.Binds, sandbox.Bind{Src: src, Dst: dst, Writable: true})
		return dst
	}
	if c.Kernel != "" {
		c.Kernel = ro(c.Kernel, sandbox.VMDir+"/kernel")
	}
	if c.RootImage != "" {
		c.RootImage = ro(c.RootImage, sandbox.VMDir+"/root.img")
	}
	if c.Disk != "" {
		c.Disk = rw(c.Disk, sandbox.VMDir+"/disk.raw")
	}
	if c.AgentConfig != "" {
		c.AgentConfig = ro(c.AgentConfig, sandbox.VMDir+"/agent.conf")
	}
	if c.UEFICode != "" {
		c.UEFICode = ro(c.UEFICode, sandbox.VMDir+"/uefi-code.fd")
		c.UEFIVars = rw(c.UEFIVars, sandbox.VMDir+"/uefi-vars.fd")
	}
	vols := make([]vm.Volume, len(c.Volumes))
	for i, v := range c.Volumes {
		v.File = ro(v.File, sandbox.VMDir+"/vol"+strconv.Itoa(i)+".img")
		vols[i] = v
	}
	c.Volumes = vols
	if c.Scratch != "" {
		c.Scratch = rw(c.Scratch, sandbox.VMDir+"/scratch.raw")
	}
	if c.Vault != "" {
		c.Vault = rw(c.Vault, sandbox.VMDir+"/vault.raw")
	}
	if c.PeerDisk != "" {
		c.PeerDisk = ro(c.PeerDisk, sandbox.VMDir+"/peer.img")
	}
	if c.UpgradeDisk != "" {
		c.UpgradeDisk = rw(c.UpgradeDisk, sandbox.VMDir+"/upgrade.raw")
	}
	c.ConsoleLog = rw(c.ConsoleLog, sandbox.VMDir+"/console.log")
	// The run directory is shared, so the QMP socket QEMU creates inside
	// the sandbox is the one the helper connects to on the host.
	sp.Binds = append(sp.Binds, sandbox.Bind{Src: r.runDir, Dst: sandbox.RunDir, Writable: true, Dir: true})
	c.QMPSocket = filepath.Join(sandbox.RunDir, filepath.Base(r.qmp))
	if c.ConsoleSocket != "" {
		c.ConsoleSocket = filepath.Join(sandbox.RunDir, filepath.Base(r.consoleSock))
	}
	if len(c.GPUs) > 0 {
		sp.Devices = append(sp.Devices, filepath.Join(s.cfg.DevVFIO, "vfio"))
		sp.Devices = append(sp.Devices, r.vfio...)
	}
	return sp
}
