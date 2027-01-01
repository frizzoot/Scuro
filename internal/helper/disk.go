package helper

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"scuro/internal/chansec"
	"scuro/internal/helperipc"
	"scuro/internal/ovmf"
	"scuro/internal/policy"
	"scuro/internal/strictjson"
	"scuro/internal/vm"
)

// Imported disk images (docs/import.md).
//
// An imported OS image boots from its own disk through firmware, with its own
// kernel and init. Its manifest (version 3, tier fullvm, boot "disk") pins the
// raw disk by SHA-256 instead of a kernel and a verity root, and is signed like
// any other. The installed disk is a read-only template: each VM gets its own
// writable copy, made the first time it starts (after the template's hash has
// been checked) and kept between runs:
//
//	<DiskDir>/NAME/disk.json   root-only record: owner, image, release, hash
//	<DiskDir>/NAME/disk.raw    the VM's disk; owned by the VM's uid only while it runs
//	<DiskDir>/NAME/vars.fd     the VM's UEFI variable store (UEFI images)
//
// The record, like a vault's, never leaves root's hands. With boot.disk set to
// "ephemeral" the copy is made fresh for every run and deleted when the VM stops.

// BootDisk is Manifest.Boot for an imported disk.
const BootDisk = "disk"

// DiskFile is the disk's file name inside the image directory.
const DiskFile = "disk.raw"

// Firmware values in DiskManifest.Firmware.
const (
	FirmwareBIOS = "bios"
	FirmwareUEFI = "uefi"
)

// DiskManifest.Agent values. AgentNone: the Scuro agent is not in the image
// (a plain import). AgentInstalled: `scuro agent install` put the agent in the
// guest as a service; the host hands it its settings through fw_cfg (see
// docs/import.md).
const (
	AgentNone      = "none"
	AgentInstalled = "installed"
)

// MaxDiskBytes bounds an imported disk (16 TiB).
const MaxDiskBytes = 16 << 40

// DiskManifest is the part of a disk image's manifest that describes the disk.
type DiskManifest struct {
	File     string `json:"file"`     // always DiskFile
	Size     uint64 `json:"size"`     // bytes
	SHA256   string `json:"sha256"`   // hex, of the whole raw file
	Firmware string `json:"firmware"` // FirmwareBIOS or FirmwareUEFI
	Bus      string `json:"bus"`      // vm.DiskVirtio, vm.DiskSATA or vm.DiskNVMe
	Agent    string `json:"agent"`    // AgentNone
}

// DiskImage is a resolved, checked disk image (the disk file itself is checked
// when a VM's copy is made; see verifyDisk).
type DiskImage struct {
	Path     string
	Size     int64
	SHA256   string
	Firmware string
	Bus      string
	Agent    string
}

// Digest is the image's pin in a policy's image.digests.
func (d *DiskImage) Digest() string { return "sha256:" + d.SHA256 }

// RepairDiskTemplatePermissions makes legacy imported disks private without
// relying on the current state of the publisher keys. The installer holds
// its upgrade guard before calling it.
func RepairDiskTemplatePermissions(root string) error {
	return repairDiskTemplatePermissions(root, true)
}

func repairDiskTemplatePermissions(root string, requireRoot bool) error {
	if err := checkOwned(root, true, requireRoot); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if !e.IsDir() || !helperipc.ValidImageName(e.Name()) {
			continue
		}
		dir := filepath.Join(root, e.Name())
		path := filepath.Join(dir, DiskFile)
		if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
			continue
		} else if err != nil {
			return err
		}
		if err := checkOwned(dir, true, requireRoot); err != nil {
			return err
		}
		if err := checkOwned(path, false, requireRoot); err != nil {
			return err
		}
		if err := os.Chmod(path, 0o600); err != nil {
			return err
		}
	}
	return nil
}

func loadDiskImage(name, dir string, m *Manifest, requireRoot bool) (*Image, error) {
	bad := func(format string, a ...any) (*Image, error) {
		return nil, fmt.Errorf("image %s: "+format, append([]any{name}, a...)...)
	}
	d := m.Disk
	switch {
	case m.Boot != BootDisk || d == nil:
		return bad("the manifest must set both boot %q and disk", BootDisk)
	case m.Version != ManifestVersion:
		return bad("a disk image needs a version %d manifest", ManifestVersion)
	case m.Tier != policy.TierFullVM:
		return bad("a disk image is tier %s, not %q", policy.TierFullVM, m.Tier)
	case m.Kernel != "" || m.Root != "" || m.KernelSHA256 != "" || m.Verity.DataBlocks != 0 || m.Verity.RootHash != "" || m.Verity.Salt != "":
		return bad("a disk image has no kernel, root filesystem or verity data")
	case d.File != DiskFile:
		return bad("bad disk file name %q", d.File)
	case d.Size == 0 || d.Size > MaxDiskBytes:
		return bad("bad disk size %d", d.Size)
	case !isHexN(d.SHA256, sha256.Size*2):
		return bad("bad disk sha256")
	}
	switch d.Firmware {
	case FirmwareBIOS, FirmwareUEFI:
	default:
		return bad("unknown firmware %q", d.Firmware)
	}
	switch d.Bus {
	case vm.DiskVirtio, vm.DiskSATA, vm.DiskNVMe:
	default:
		return bad("unknown disk bus %q", d.Bus)
	}
	if d.Agent != AgentNone && d.Agent != AgentInstalled {
		return bad("unknown agent setting %q", d.Agent)
	}
	p := filepath.Join(dir, d.File)
	if err := checkOwned(p, false, requireRoot); err != nil {
		return nil, err
	}
	st, err := os.Stat(p)
	if err != nil {
		return nil, err
	}
	// Imports before the disk was made private left it readable by every
	// user, and it holds the guest's data. The helper runs as root and takes
	// those read bits away when it loads the image.
	if requireRoot && st.Mode().Perm()&0o077 != 0 {
		if err := os.Chmod(p, st.Mode().Perm()&0o700); err != nil {
			return bad("cannot make %s readable by root only: %v", DiskFile, err)
		}
	}
	// A truncated or swapped file is caught here without reading it; its
	// contents are hashed when a VM's disk is made from it.
	if uint64(st.Size()) != d.Size {
		return bad("%s is %d bytes, the signed manifest says %d", DiskFile, st.Size(), d.Size)
	}
	return &Image{
		Tier:    m.Tier,
		Release: m.Release,
		Disk: &DiskImage{
			Path: p, Size: st.Size(), SHA256: d.SHA256,
			Firmware: d.Firmware, Bus: d.Bus, Agent: d.Agent,
		},
	}, nil
}

func isHexN(s string, n int) bool {
	if len(s) != n {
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

// checkDiskPolicy refuses what a guest without the Scuro agent cannot provide.
// Failing here is the point: a policy that asks for encrypted scratch, a
// vault, signed volumes or a secure channel must not start without them.
func checkDiskPolicy(p *policy.Policy, d *DiskImage) error {
	var no []string
	if p.Resources.ScratchMiB > 0 {
		no = append(no, "resources.scratch_mib (the guest agent sets up the scratch disk)")
	}
	if p.Resources.VaultMiB > 0 {
		no = append(no, "resources.vault_mib (the guest agent unlocks the vault)")
	}
	if len(p.Volumes) > 0 {
		no = append(no, "volumes (the guest agent mounts them)")
	}
	if d.Agent == AgentNone && p.Network.SecureChannel == policy.SecureRequired {
		no = append(no, "network.secure_channel \"required\" (the guest has no agent to hold the other end)")
	}
	if d.Agent == AgentNone && p.Network.EndToEnd == policy.EndToEndRequired {
		no = append(no, "network.end_to_end \"required\" (the guest has no agent to hold the other end)")
	}
	if len(p.Network.Secrets) > 0 {
		no = append(no, "network.secrets (credential swap puts a placeholder in a workload's environment, and an imported guest has no workload)")
	}
	if len(p.GPU.Devices) > 0 && p.GPU.VRAMWipe != policy.VRAMWipeOff {
		no = append(no, "a GPU without gpu.vram_wipe \"off_insecure\" (only the Scuro PID 1 agent wipes GPU memory; the card keeps this VM's data afterwards)")
	}
	if len(no) > 0 {
		return fmt.Errorf("helper: %s is an imported disk image, and this policy asks for what the Scuro agent in a guest it does not own cannot give: %s", p.Name, join(no))
	}
	if len(p.Image.Digests) > 0 {
		for _, dg := range p.Image.Digests {
			if dg == d.Digest() {
				return nil
			}
		}
		return fmt.Errorf("helper: the policy of %s pins other images than this one (its digest is %s)", p.Name, d.Digest())
	}
	return nil
}

func join(s []string) string {
	out := ""
	for i, x := range s {
		if i > 0 {
			out += "; "
		}
		out += x
	}
	return out
}

// diskFileID identifies a file's content as far as the file system can tell:
// a change to the file changes at least one of these.
type diskFileID struct {
	dev, ino         uint64
	size, mtim, ctim int64
}

func fileID(st os.FileInfo) (diskFileID, bool) {
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return diskFileID{}, false
	}
	return diskFileID{dev: uint64(sys.Dev), ino: sys.Ino, size: sys.Size,
		mtim: sys.Mtim.Nano(), ctim: sys.Ctim.Nano()}, true
}

type verifiedDisk struct {
	id  diskFileID
	sum string
}

// verifyDisk checks that the installed disk still has the SHA-256 the signed
// manifest names. Reading a big disk takes a while, so a positive result is
// remembered for as long as the file is unchanged (same inode, size, mtime and
// ctime; the file is root-owned and read-only, and only root can change ctime
// back). The helper's memory is the only place it is kept.
func (s *Server) verifyDisk(d *DiskImage) error {
	st, err := os.Stat(d.Path)
	if err != nil {
		return err
	}
	id, ok := fileID(st)
	s.mu.Lock()
	known, hit := s.diskOK[d.Path]
	s.mu.Unlock()
	if ok && hit && known.id == id && known.sum == d.SHA256 {
		return nil
	}
	f, err := os.Open(d.Path)
	if err != nil {
		return err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return err
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != d.SHA256 {
		return fmt.Errorf("helper: the disk of the image does not match the signed manifest (sha256 %s, signed %s)", got, d.SHA256)
	}
	if ok {
		s.mu.Lock()
		if s.diskOK == nil {
			s.diskOK = map[string]verifiedDisk{}
		}
		s.diskOK[d.Path] = verifiedDisk{id: id, sum: d.SHA256}
		s.mu.Unlock()
	}
	return nil
}

// diskMeta is DiskDir/NAME/disk.json.
type diskMeta struct {
	Version   int    `json:"version"`
	ID        string `json:"id,omitempty"` // random; empty in a record from before disks had one
	Owner     int    `json:"owner"`        // host uid that made it; 0 = root
	Image     string `json:"image"`
	Release   uint64 `json:"release"`
	BaseSHA   string `json:"base_sha256"`
	Size      int64  `json:"size"`
	UEFI      bool   `json:"uefi"`
	Ephemeral bool   `json:"ephemeral,omitempty"`
	Created   int64  `json:"created"`
}

// diskOwnerFile is DiskDir/NAME/owner: the uid of the disk's owner, written
// before anything else of the disk and removed after its record. It is the
// evidence of who owns a disk whose record (disk.json) cannot be read, so the
// owner is told such a disk stays and no other user learns of it.
const diskOwnerFile = "owner"

func writeDiskOwner(dir string, owner int) error {
	f, err := os.OpenFile(filepath.Join(dir, diskOwnerFile), os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	_, werr := f.WriteString(strconv.Itoa(owner) + "\n")
	return errors.Join(werr, f.Close())
}

// diskOwner reads the owner evidence of the disk in dir.
func diskOwner(dir string) (int, bool) {
	f, err := os.OpenFile(filepath.Join(dir, diskOwnerFile), os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return 0, false
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 32))
	if err != nil {
		return 0, false
	}
	uid, err := strconv.Atoi(strings.TrimSpace(string(b)))
	return uid, err == nil && uid >= 0
}

// mayKnowUnreadable reports whether owner may learn of the disk in dir whose
// record cannot be read: root may, and so may the owner the evidence names.
func mayKnowUnreadable(dir string, owner int) bool {
	if owner == 0 {
		return true
	}
	uid, ok := diskOwner(dir)
	return ok && uid == owner
}

func readDiskMeta(dir string) (*diskMeta, error) {
	f, err := os.OpenFile(filepath.Join(dir, "disk.json"), os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 64<<10))
	if err != nil {
		return nil, err
	}
	if err := strictjson.Version(strictjson.VersionIn(data, "version"), 1); err != nil {
		return nil, fmt.Errorf("disk record %s: %w", dir, err)
	}
	var m diskMeta
	if err := json.NewDecoder(bytes.NewReader(data)).Decode(&m); err != nil {
		return nil, fmt.Errorf("disk record %s: %w", dir, err)
	}
	if m.Version != 1 || m.Size <= 0 || !helperipc.ValidImageName(m.Image) {
		return nil, fmt.Errorf("disk record %s is not valid", dir)
	}
	return &m, nil
}

// diskPlan is what start needs of a prepared VM disk.
type diskPlan struct {
	dir, raw, vars string
	ephemeral      bool
	uefi           bool
}

func (s *Server) diskDir(name string) string { return filepath.Join(s.cfg.DiskDir, name) }

// own lists the files that belong to the VM's uid while it runs.
func (d *diskPlan) own() []string {
	if d.uefi {
		return []string{d.raw, d.vars}
	}
	return []string{d.raw}
}

// prepareDisk makes (first start, or every start when ephemeral) or reopens the
// VM's own disk and gives its files to the VM's uid. cleanups gets what undoes
// it if the start fails afterwards.
// makeStateDir makes a VM's own directory dir (0711) under parent (0755) and
// registers its removal for a failed start. Directory modes are the ones both
// callers always used.
func makeStateDir(parent, dir string, cleanups *[]func() error) error {
	if err := os.MkdirAll(parent, 0o755); err != nil {
		return err
	}
	if err := os.Mkdir(dir, 0o711); err != nil {
		return err
	}
	*cleanups = append(*cleanups, func() error { return os.RemoveAll(dir) })
	return os.Chmod(dir, 0o711)
}

func (s *Server) prepareDisk(p *policy.Policy, image string, img *Image, uid, owner int, cleanups *[]func() error) (*diskPlan, error) {
	d := img.Disk
	if s.cfg.DiskDir == "" {
		return nil, errors.New("helper: imported disk images need the helper's -disks directory")
	}
	uefi := d.Firmware == FirmwareUEFI
	if uefi && (s.cfg.OVMFCode == "" || s.cfg.OVMFVars == "") {
		return nil, fmt.Errorf("helper: %s boots with UEFI, but the host has no OVMF firmware (install package ovmf on Debian and Ubuntu, edk2-ovmf on Fedora and Arch, or pass -ovmf-code and -ovmf-vars)", image)
	}
	ephemeral := p.Boot.Disk == policy.DiskEphemeral
	dir := s.diskDir(p.Name)
	dp := &diskPlan{dir: dir, raw: filepath.Join(dir, "disk.raw"), vars: filepath.Join(dir, "vars.fd"), ephemeral: ephemeral, uefi: uefi}
	giveBack := func() error { return chownTree(dp.own(), 0) }

	meta, err := readDiskMeta(dir)
	if err == nil && meta.Ephemeral {
		// Left behind by a run that was killed with the helper.
		if err := os.RemoveAll(dir); err != nil {
			return nil, err
		}
		meta, err = nil, os.ErrNotExist
	}
	switch {
	case errors.Is(err, os.ErrNotExist):
		if _, serr := os.Lstat(dir); serr == nil {
			return nil, fmt.Errorf("helper: %s exists without a valid record. Remove it as root", dir)
		}
		if p.Image.DiskVerify != policy.DiskVerifyOff {
			if err := s.verifyDisk(d); err != nil {
				return nil, err
			}
		} else {
			s.log.Warn("the disk image is NOT checked against its signed hash (image.disk_verify is off_insecure): a swapped disk file would be run as it is", "name", p.Name, "image", image)
		}
		if err := makeStateDir(s.cfg.DiskDir, dir, cleanups); err != nil {
			return nil, err
		}
		if err := writeDiskOwner(dir, owner); err != nil {
			return nil, err
		}
		if err := copyOwned(dp.raw, d.Path, uid, d.Size); err != nil {
			return nil, fmt.Errorf("helper: making the disk of %s: %w", p.Name, err)
		}
		if uefi {
			if err := copyOwned(dp.vars, s.cfg.OVMFVars, uid, -1); err != nil {
				return nil, fmt.Errorf("helper: making the UEFI variable store of %s: %w", p.Name, err)
			}
		}
		b, _ := json.Marshal(diskMeta{Version: 1, ID: rand.Text(), Owner: owner, Image: image, Release: img.Release, BaseSHA: d.SHA256,
			Size: d.Size, UEFI: uefi, Ephemeral: ephemeral, Created: time.Now().Unix()})
		f, err := os.OpenFile(filepath.Join(dir, "disk.json"), os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, 0o600)
		if err != nil {
			return nil, err
		}
		_, werr := f.Write(b)
		if cerr := f.Close(); werr == nil {
			werr = cerr
		}
		if werr != nil {
			return nil, werr
		}
		s.log.Info("vm disk created", "name", p.Name, "image", image, "release", img.Release, "ephemeral", ephemeral, "owner_uid", owner)
		*cleanups = append(*cleanups, giveBack)
		return dp, nil
	case err != nil:
		return nil, fmt.Errorf("helper: disk of %s: %w", p.Name, err)
	}

	// A persistent disk exists: it is the VM's own state, so it is never
	// replaced or reset by a start.
	if ephemeral {
		return nil, fmt.Errorf("helper: %s has a persistent disk, and its policy now asks for a fresh one every run. Refusing to throw the disk away (remove it with: scuro disk rm %s)", p.Name, p.Name)
	}
	if !canUseDisk(meta, owner) {
		return nil, fmt.Errorf("helper: the disk of %s belongs to another user, and only its owner or root may use it", p.Name)
	}
	if meta.Image != image {
		return nil, fmt.Errorf("helper: the disk of %s was made from the image %s, not %s. Start it with its own image, or remove the disk (scuro disk rm %s)", p.Name, meta.Image, image, p.Name)
	}
	if meta.UEFI != uefi {
		return nil, fmt.Errorf("helper: the disk of %s was set up for %s firmware, and the image now says %s. Refusing to change that (remove the disk with: scuro disk rm %s)", p.Name, fwName(meta.UEFI), fwName(uefi), p.Name)
	}
	if meta.BaseSHA != d.SHA256 {
		s.log.Warn("the image changed since this VM's disk was made; the disk keeps its own contents (reset it with: scuro disk rm)", "name", p.Name, "image", image)
	}
	if st, err := os.Lstat(dp.raw); err != nil || !st.Mode().IsRegular() || st.Size() != meta.Size {
		return nil, fmt.Errorf("helper: the disk of %s is missing or changed (%s)", p.Name, dp.raw)
	}
	if uefi {
		if st, err := os.Lstat(dp.vars); err != nil || !st.Mode().IsRegular() {
			return nil, fmt.Errorf("helper: the UEFI variable store of %s is missing (%s)", p.Name, dp.vars)
		}
	}
	*cleanups = append(*cleanups, giveBack)
	if err := chownTree(dp.own(), uid); err != nil {
		return nil, fmt.Errorf("helper: disk of %s: %w", p.Name, err)
	}
	return dp, nil
}

func fwName(uefi bool) string {
	if uefi {
		return "UEFI"
	}
	return "BIOS"
}

// canUseDisk says whether the host user owner (0: root) may use the disk.
func canUseDisk(m *diskMeta, owner int) bool { return owner == 0 || owner == m.Owner }

// copyOwned makes dst, a new file owned by uid, as a copy of src that keeps
// src's holes. size is the exact length it must have (-1: whatever src has).
func copyOwned(dst, src string, uid int, size int64) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	st, err := in.Stat()
	if err != nil {
		return err
	}
	if size >= 0 && st.Size() != size {
		return fmt.Errorf("%s changed size while it was being copied", src)
	}
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	if err := copySparse(out, in, st.Size()); err != nil {
		out.Close()
		return err
	}
	if err := out.Chown(uid, uid); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

// copySparse copies n bytes from in to out and leaves out n bytes long, but
// copies only the data ranges the file system reports (SEEK_DATA/SEEK_HOLE):
// a mostly empty 100 GiB disk costs what its data costs. A file system that
// cannot report holes gets a plain copy.
func copySparse(out, in *os.File, n int64) error {
	if err := out.Truncate(n); err != nil {
		return err
	}
	const seekData, seekHole = 3, 4
	var off int64
	for off < n {
		data, err := in.Seek(off, seekData)
		if errors.Is(err, syscall.ENXIO) {
			break // only a hole is left
		}
		if err != nil {
			if off == 0 {
				return copyPlain(out, in)
			}
			return err
		}
		hole, err := in.Seek(data, seekHole)
		if err != nil {
			return err
		}
		if hole > n {
			hole = n
		}
		if _, err := in.Seek(data, io.SeekStart); err != nil {
			return err
		}
		if _, err := out.Seek(data, io.SeekStart); err != nil {
			return err
		}
		if _, err := io.CopyN(out, in, hole-data); err != nil {
			return err
		}
		off = hole
	}
	return out.Sync()
}

func copyPlain(out, in *os.File) error {
	if _, err := in.Seek(0, io.SeekStart); err != nil {
		return err
	}
	if _, err := out.Seek(0, io.SeekStart); err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		return err
	}
	return out.Sync()
}

// planDiskTPM decides about a virtual TPM for a guest without the agent. The
// guest can use one itself, but nothing measures its boot or checks a quote,
// so it is attached only when the policy requires it.
func (s *Server) planDiskTPM(p *policy.Policy) (tpmPlan, error) {
	if p.Boot.TPM != policy.TPMRequired {
		return tpmPlan{}, nil
	}
	if s.cfg.Swtpm == "" {
		return tpmPlan{}, errors.New("helper: this policy requires a virtual TPM, but swtpm is not installed (package swtpm)")
	}
	return tpmPlan{on: true, required: true}, nil
}

// disks lists the VM disks the host user owner (0: root, sees all) may see.
// A disk whose record cannot be read is listed as Unreadable for root, and
// for the owner its owner evidence names. Another user's entry must neither
// show to a user nor fail that user's list.
func (s *Server) disks(owner int) ([]helperipc.DiskInfo, error) {
	if s.cfg.DiskDir == "" {
		return nil, nil
	}
	ents, err := os.ReadDir(s.cfg.DiskDir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []helperipc.DiskInfo
	for _, e := range ents {
		// Only a VM name can be a disk; any other entry is not listed, so
		// its name never reaches a terminal.
		if !e.IsDir() || !policy.ValidName(e.Name()) {
			continue
		}
		dir := filepath.Join(s.cfg.DiskDir, e.Name())
		meta, err := readDiskMeta(dir)
		if err != nil {
			if mayKnowUnreadable(dir, owner) {
				out = append(out, helperipc.DiskInfo{Name: e.Name(), Unreadable: true})
			}
			continue
		}
		if !canUseDisk(meta, owner) {
			continue
		}
		_, inUse := s.vms[e.Name()]
		out = append(out, helperipc.DiskInfo{Name: e.Name(), ID: meta.ID, Image: meta.Image, Bytes: uint64(meta.Size),
			OwnerUID: meta.Owner, InUse: inUse, Ephemeral: meta.Ephemeral, Created: meta.Created})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// diskLookup reports the one disk called name, for a caller that must
// know whether it is gone, such as a trial confirming its cleanup: no row
// when its folder is absent, and an Unreadable row when the folder exists
// but its record cannot be read. A user other than root gets the same
// answer, no row, for an absent disk, another user's disk and an unreadable
// disk whose owner evidence does not name them, so a name tells them
// nothing about other users. The owner evidence outlasts the record while a
// disk is deleted, so a disk that may still hold the user's data is never
// answered as absent to them.
func (s *Server) diskLookup(name string, owner int) ([]helperipc.DiskInfo, error) {
	if !policy.ValidName(name) {
		return nil, fmt.Errorf("helper: bad disk name %q", name)
	}
	if s.cfg.DiskDir == "" {
		return nil, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	dir := s.diskDir(name)
	if _, err := os.Lstat(dir); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	meta, err := readDiskMeta(dir)
	if err != nil {
		if !mayKnowUnreadable(dir, owner) {
			return nil, nil
		}
		return []helperipc.DiskInfo{{Name: name, Unreadable: true}}, nil
	}
	if !canUseDisk(meta, owner) {
		return nil, nil
	}
	_, inUse := s.vms[name]
	return []helperipc.DiskInfo{{Name: name, ID: meta.ID, Image: meta.Image, Bytes: uint64(meta.Size),
		OwnerUID: meta.Owner, InUse: inUse, Ephemeral: meta.Ephemeral, Created: meta.Created}}, nil
}

// errNoDiskToRemove is the one answer for a disk the caller may not know
// about: absent, another user's, or unreadable with no owner evidence
// naming the caller. The same name gets the same answer in each case.
var errNoDiskToRemove = errors.New("helper: no disk is available to remove for this account")

// removeDisk deletes a VM's disk for good. Refused while the VM runs. A
// disk whose record cannot be read is kept: its owner evidence lets its
// owner and root know why, but is never authority to delete it. A non-empty
// expected ID refuses any other disk, and a disk that has no ID.
func (s *Server) removeDisk(name string, owner int, expected string) error {
	if !policy.ValidName(name) {
		return fmt.Errorf("helper: bad disk name %q", name)
	}
	if s.cfg.DiskDir == "" {
		return errNoDiskToRemove
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	dir := s.diskDir(name)
	if _, err := os.Lstat(dir); err != nil {
		if owner == 0 && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return errNoDiskToRemove
	}
	meta, err := readDiskMeta(dir)
	if err != nil {
		if !mayKnowUnreadable(dir, owner) {
			return errNoDiskToRemove
		}
		if owner == 0 {
			return fmt.Errorf("helper: the record of the disk of %s cannot be read, so its files were kept. Inspect them in %s", name, dir)
		}
		return fmt.Errorf("helper: the record of the disk of %s cannot be read, so its files were kept. Ask the host administrator to inspect them", name)
	}
	if !canUseDisk(meta, owner) {
		return errNoDiskToRemove
	}
	if _, up := s.vms[name]; up {
		return fmt.Errorf("helper: %s is running. Stop it first", name)
	}
	if expected != "" && meta.ID != expected {
		return errors.New("this disk is different from the one selected for removal")
	}
	if err := os.RemoveAll(dir); err != nil {
		return err
	}
	s.log.Info("vm disk removed", "name", name, "by_uid", owner)
	return nil
}

// FindOVMF returns the host's UEFI firmware and its empty variable store, or
// empty strings when there is none.
func FindOVMF() (code, vars string) { return ovmf.Find("") }

// agentSettings is the text the guest agent reads from fw_cfg: the words a
// Scuro image gets on its kernel command line. The marker tells the agent it
// was started by Scuro even when no other setting applies.
func agentSettings(trustKey string, endToEnd bool) string {
	var b strings.Builder
	b.WriteString("# written by scuro-helper for this boot\nscuro.imported=on\n")
	if trustKey != "" {
		b.WriteString(chansec.CmdlineKey + "=" + trustKey + "\n")
	}
	if endToEnd {
		b.WriteString("scuro.e2e=on\n")
	}
	return b.String()
}

// writeAgentSettings creates the fw_cfg file in the VM's run directory.
func writeAgentSettings(path, text string, uid int) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	_, werr := f.WriteString(text)
	cherr := f.Chown(uid, uid)
	if err := errors.Join(werr, cherr, f.Close()); err != nil {
		return err
	}
	return nil
}

// removeEphemeralDisk deletes a fresh-every-run disk. Its record
// (disk.json) and then its owner evidence go last: a deletion that fails
// part way leaves one of them, so the disk is still listed to its owner
// (scuro disk ls) and a trial reports it as kept or unknown, never removed.
func removeEphemeralDisk(dir string) error {
	ents, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, e := range ents {
		if e.Name() == "disk.json" || e.Name() == diskOwnerFile {
			continue
		}
		if err := removeTree(filepath.Join(dir, e.Name())); err != nil {
			return err
		}
	}
	for _, last := range []string{"disk.json", diskOwnerFile} {
		if err := removeFile(filepath.Join(dir, last)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return os.Remove(dir)
}

// removeFile is os.Remove; tests make it fail.
var removeFile = os.Remove

// removeTree is os.RemoveAll; tests make it fail.
var removeTree = os.RemoveAll
