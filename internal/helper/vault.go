package helper

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"

	"scuro/internal/atomicdir"
	"scuro/internal/helperipc"
	"scuro/internal/policy"
	"scuro/internal/strictjson"
	"scuro/internal/vaultbackup"
	"scuro/internal/vaultformat"
)

// Vaults are persistent per-VM disks (policy resources.vault_mib). Each lives
// in its own directory under Config.VaultDir or at a location selected by
// the root-owned record there (see vault_location.go):
//
//	NAME/             root-owned, 0711: VM uids can pass through, not list it
//	NAME/vault.json   root-only record: owner, size, sealed or plain
//	NAME/vault.raw    the disk; owned by the VM's uid only while it runs
//	NAME/tpm/         the VM's swtpm state (sealed vaults), same ownership rule
//
// A vault is never deleted by a stop; only `scuro vault rm` removes it.
// Between runs everything is root-owned and 0600, so a later VM that happens
// to be given the same uid cannot reach it.

type vaultMeta struct {
	ID      string            `json:"id,omitempty"`
	Version int               `json:"version"`
	Owner   int               `json:"owner"` // host uid that created it; 0 = root
	MiB     int               `json:"mib"`
	Sealed  bool              `json:"sealed"`
	Boot    *vaultbackup.Boot `json:"boot,omitempty"`
	// Pending is an approved upgrade in progress; UpgradeError says why its
	// last step failed. See vault_upgrade.go.
	Pending      *vaultPending `json:"pending,omitempty"`
	UpgradeError string        `json:"upgrade_error,omitempty"`
}

// vaultPlan is what start needs of a prepared vault.
type vaultPlan struct {
	dir, raw, tpmState, id string
	sealed                 bool
	external               bool
	initializing           bool
	recorded               *vaultbackup.Boot // the boot the key is sealed to, when known
	pending                *vaultPending     // an approved upgrade in progress
	upgrade                string            // this boot is an upgrade step (vaultformat.Upgrade*)
	newBoot                *vaultbackup.Boot // measure step: the boot being measured
	completing             bool              // this ordinary boot is the pending upgrade's target
	recoveryDisk           string            // disposable header used to prove the original key opens
	recoveryTarget         string            // binds the response to this maintenance boot
	growTo                 int               // planned only; committed after boot admission
}

func readVaultMeta(dir string) (*vaultMeta, error) {
	st, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if !st.IsDir() {
		return nil, errors.New("vault: record directory is not a real directory")
	}
	f, err := os.OpenFile(filepath.Join(dir, "vault.json"), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err = f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() || st.Size() > vaultbackup.MaxManifest {
		return nil, errors.New("vault: invalid or oversized record")
	}
	data, err := io.ReadAll(io.LimitReader(f, vaultbackup.MaxManifest+1))
	if err != nil {
		return nil, err
	}
	var m vaultMeta
	if err := vaultbackup.Decode(data, &m); err != nil {
		return nil, fmt.Errorf("vault record: %w", err)
	}
	if err := strictjson.Version(m.Version, 1); err != nil {
		return nil, fmt.Errorf("vault record: %w", err)
	}
	if m.Version != 1 || m.Owner < 0 || m.MiB < 16 || int64(m.MiB) > vaultbackup.MaxDisk>>20 {
		return nil, errors.New("vault record is not valid")
	}
	return &m, nil
}

func readVaultHeader(path string) (vaultformat.Header, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return vaultformat.Header{}, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return vaultformat.Header{}, err
	}
	if !st.Mode().IsRegular() {
		return vaultformat.Header{}, errors.New("vault: disk is not a regular file")
	}
	b := make([]byte, vaultformat.HeaderSize)
	if _, err := io.ReadFull(f, b); err != nil {
		return vaultformat.Header{}, err
	}
	return vaultformat.DecodeHeader(b)
}

// canUseVault says whether the host user owner (0: root) may use the vault.
func canUseVault(m *vaultMeta, owner int) bool { return owner == 0 || owner == m.Owner }

// chownTree gives a vault's files to uid (0 to take them back). It never
// follows symlinks.
func chownTree(paths []string, uid int) error {
	var errs []error
	for _, p := range paths {
		err := filepath.WalkDir(p, func(path string, d os.DirEntry, err error) error {
			if err == nil {
				err = os.Lchown(path, uid, uid)
			}
			if err = ignoreMissing(err); err != nil {
				errs = append(errs, err)
			}
			return nil
		})
		if err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// A missing external drive cannot be scanned on the next boot. Before
// dropping the local UID guard, verify that we still have the same vault
// and make the return to root durable on that drive. Missing paths here
// are a cleanup failure, even if the VM itself has gone away.
func (v *vaultPlan) reclaim() error {
	own := []string{v.raw}
	if v.sealed {
		own = append(own, v.tpmState)
	}
	if !v.external {
		return chownTree(own, 0)
	}
	meta, err := readVaultMeta(v.dir)
	if err != nil {
		return err
	}
	if meta.ID != v.id {
		return errors.New("vault: storage changed during cleanup")
	}
	for _, p := range own {
		err := filepath.WalkDir(p, func(path string, d os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if !d.IsDir() && !d.Type().IsRegular() {
				return fmt.Errorf("vault: unexpected entry %s during cleanup", path)
			}
			f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
			if err != nil {
				return err
			}
			return errors.Join(f.Chown(0, 0), f.Sync(), f.Close())
		})
		if err != nil {
			return err
		}
	}
	return syncVaultDir(v.dir)
}

// prepareVault creates the vault for p on first use, or checks and reopens
// the existing one, and hands its files to the VM's uid. cleanups gets what
// undoes it if the start fails afterwards.
func (s *Server) prepareVault(p *policy.Policy, uid, owner int, cleanups *[]func() error) (*vaultPlan, error) {
	mib := p.Resources.VaultMiB
	sealed := p.Resources.VaultSeal == ""
	dir, err := s.resolveVault(p.Name)
	if err != nil {
		return nil, err
	}
	vp := &vaultPlan{dir: dir, raw: filepath.Join(dir, "vault.raw"), tpmState: filepath.Join(dir, "tpm"), sealed: sealed}
	own := []string{vp.raw}
	if sealed {
		own = append(own, vp.tpmState)
	}
	vp.external = dir != filepath.Join(s.cfg.VaultDir, p.Name)

	meta, err := readVaultMeta(dir)
	switch {
	case errors.Is(err, os.ErrNotExist):
		if vp.external {
			return nil, errors.New("vault: missing external vault. Check the storage mount")
		}
		if err := createVault(s.cfg.VaultDir, vp, owner, uid, mib, cleanups); err != nil {
			return nil, err
		}
		vp.initializing = sealed
		s.log.Info("vault created", "name", p.Name, "mib", mib, "sealed", sealed, "owner_uid", owner)
		return vp, nil
	case err != nil:
		return nil, fmt.Errorf("helper: vault %s: %w", p.Name, err)
	}

	vp.id = meta.ID
	if err := checkVaultPolicy(p, owner, meta, vp.raw); err != nil {
		return nil, err
	}
	if sealed {
		if st, err := os.Lstat(vp.tpmState); err != nil || !st.IsDir() {
			return nil, fmt.Errorf("helper: the vault TPM state of %s is missing (%s). The vault cannot be unlocked without it", p.Name, vp.tpmState)
		}
	}
	if sealed {
		empty, err := sealedVaultEmpty(vp.raw)
		if err != nil {
			return nil, err
		}
		vp.initializing = empty
		if !empty {
			vp.recorded, vp.pending = meta.Boot, meta.Pending
		}
	}
	if mib > meta.MiB {
		vp.growTo = mib
	}
	*cleanups = append(*cleanups, vp.reclaim)
	if err := chownTree(own, uid); err != nil {
		return nil, fmt.Errorf("helper: vault %s: %w", p.Name, err)
	}
	return vp, nil
}

func checkVaultPolicy(p *policy.Policy, owner int, meta *vaultMeta, raw string) error {
	if !canUseVault(meta, owner) {
		return fmt.Errorf("helper: the vault of %s belongs to another user, and only its owner or root may use it", p.Name)
	}
	if mib := p.Resources.VaultMiB; mib < meta.MiB {
		return fmt.Errorf("helper: the vault of %s is %d MiB and the policy says %d. A vault can grow but not shrink. Keep the policy at %d MiB or more to preserve this data, or back up and migrate it", p.Name, meta.MiB, mib, meta.MiB)
	}
	if sealed := p.Resources.VaultSeal == ""; meta.Sealed != sealed {
		return fmt.Errorf("helper: the vault of %s was made %s and the policy now asks for %s. Refusing to change the vault protection. Restore the original setting to preserve this data", p.Name, sealedName(meta.Sealed), sealedName(sealed))
	}
	if st, err := os.Lstat(raw); err != nil || !st.Mode().IsRegular() || st.Size() != int64(meta.MiB)<<20 {
		return fmt.Errorf("helper: the vault disk of %s is missing or changed (%s)", p.Name, raw)
	}
	return nil
}

const vaultInitPrefix = ".init-"

// Publish a complete empty vault in one operation. An interrupted
// initialization cannot leave a partially created vault under its final name.
func createVault(parent string, v *vaultPlan, owner, uid, mib int, cleanups *[]func() error) error {
	if err := os.MkdirAll(parent, 0o755); err != nil {
		return err
	}
	stage, err := os.MkdirTemp(parent, vaultInitPrefix)
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)
	raw := filepath.Join(stage, "vault.raw")
	if err := createOwned(raw, uid, int64(mib)<<20); err != nil {
		return err
	}
	f, err := os.Open(raw)
	if err != nil {
		return err
	}
	if err := errors.Join(f.Sync(), f.Close()); err != nil {
		return err
	}
	if v.sealed {
		if err := mkdirOwned(filepath.Join(stage, "tpm"), uid); err != nil {
			return err
		}
	}
	v.id = rand.Text()
	data, err := json.Marshal(vaultMeta{Version: 1, ID: v.id, Owner: owner, MiB: mib, Sealed: v.sealed})
	if err != nil {
		return err
	}
	if err := writeVaultFile(filepath.Join(stage, "vault.json"), data); err != nil {
		return err
	}
	if err := os.Chmod(stage, 0o711); err != nil {
		return err
	}
	if err := syncVaultDir(stage); err != nil {
		return err
	}
	if err := atomicdir.RenameNoReplace(stage, v.dir); err != nil {
		return err
	}
	*cleanups = append(*cleanups, func() error { return os.RemoveAll(v.dir) })
	return syncVaultDir(parent)
}

// Commit growth only after the requested image/boot/settings have been
// admitted. If process launch fails, no guest has used the new space and the
// start cleanup can safely restore the original size and record.
func (s *Server) applyVaultGrowth(name string, v *vaultPlan, cleanups *[]func() error) error {
	if v == nil || v.growTo == 0 {
		return nil
	}
	meta, err := readVaultMeta(v.dir)
	if err != nil {
		return err
	}
	original := *meta
	if err := s.growVault(name, v.dir, v.raw, meta, v.growTo); err != nil {
		return err
	}
	*cleanups = append(*cleanups, func() error {
		// This cleanup is run only before QEMU has successfully started.
		f, err := os.OpenFile(v.raw, os.O_WRONLY|syscall.O_NOFOLLOW, 0)
		if err == nil {
			err = f.Truncate(int64(original.MiB) << 20)
			if err == nil {
				err = f.Sync()
			}
			f.Close()
		}
		if err == nil {
			err = writeVaultMeta(v.dir, &original)
		}
		if err != nil {
			s.log.Error("could not restore vault growth after failed launch; inspect retained disk and record", "name", name, "err", err)
		}
		return err
	})
	return nil
}

// growVault makes the vault's disk file bigger, to the size the policy now
// asks for. The guest's agent grows the file system into the new space when
// it opens the vault, which does not change what the vault's key is sealed
// to. The blocks are reserved first, so a full host disk fails here and the
// vault stays as it was.
func (s *Server) growVault(name, dir, raw string, meta *vaultMeta, mib int) error {
	if int64(mib) > vaultbackup.MaxDisk>>20 {
		return fmt.Errorf("helper: the vault of %s cannot be more than %d MiB", name, vaultbackup.MaxDisk>>20)
	}
	st, err := os.Lstat(raw)
	if err != nil || !st.Mode().IsRegular() || st.Size() != int64(meta.MiB)<<20 {
		return fmt.Errorf("helper: the vault disk of %s is missing or changed (%s)", name, raw)
	}
	f, err := os.OpenFile(raw, os.O_WRONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	size := int64(mib) << 20
	if err := f.Truncate(size); err != nil {
		return fmt.Errorf("helper: growing the vault of %s: %w", name, err)
	}
	undo := func() { f.Truncate(int64(meta.MiB) << 20) }
	if err := syscall.Fallocate(int(f.Fd()), 0, int64(meta.MiB)<<20, size-int64(meta.MiB)<<20); err != nil && !errors.Is(err, syscall.EOPNOTSUPP) {
		undo()
		return fmt.Errorf("helper: growing the vault of %s to %d MiB: not enough room on the host disk (%v). The vault is unchanged", name, mib, err)
	}
	grown := *meta
	grown.MiB = mib
	if err := writeVaultMeta(dir, &grown); err != nil {
		undo()
		return fmt.Errorf("helper: growing the vault of %s: %w", name, err)
	}
	s.log.Info("vault grown", "name", name, "from_mib", meta.MiB, "mib", mib)
	meta.MiB = mib
	return nil
}

// checkVaultBoot refuses a start whose boot differs from the one the vault's
// key is sealed to: the guest would get no key, log LOCKED and not run its
// workload. Refusing here says so before anything boots, and says what
// changed. The target of a finished approved upgrade is accepted too (and
// marked, so the record follows once the guest has opened the vault). A
// vault with no recorded boot is not checked: nothing is guessed.
func checkVaultBoot(name string, v *vaultPlan, cmdline, digest string) error {
	if v == nil || !v.sealed || v.recorded == nil {
		return nil
	}
	diff := vaultformat.BootDiff(v.recorded.Cmdline, cmdline)
	if len(diff) == 0 && (v.recorded.ManifestDigest == "" || v.recorded.ManifestDigest == digest) {
		return nil
	}
	if p := v.pending; p != nil && p.Ready && p.Boot.ManifestDigest == digest && len(vaultformat.BootDiff(p.Boot.Cmdline, cmdline)) == 0 {
		v.completing = true
		return nil
	}
	if len(diff) == 0 {
		diff = []string{"signed image manifest"}
	}
	return fmt.Errorf("helper: starting %s would leave its vault locked: this boot differs from the one that created the vault (%s). The VM was not started and the data is unchanged. Restore the original settings and image, upgrade the vault (scuro vault upgrade %s), or back up the vault first (scuro vault backup)", name, strings.Join(diff, ", "), name)
}

// checkVaultTPM refuses a sealed vault when the VM gets no virtual TPM: the
// key has nowhere to be sealed.
func checkVaultTPM(p *policy.Policy, tp tpmPlan) error {
	if p.Resources.VaultMiB == 0 || p.Resources.VaultSeal != "" || tp.on {
		return nil
	}
	why := tp.why
	if why == "" {
		why = "the host runs without virtual TPMs (-insecure-no-vtpm) or this policy turns the TPM off"
	}
	return fmt.Errorf("helper: the vault's key is sealed in the virtual TPM, but %s (enable the virtual TPM before using this vault)", why)
}

func sealedName(sealed bool) string {
	if sealed {
		return "encrypted and sealed to the virtual TPM"
	}
	return "unencrypted"
}

// vaults lists the vaults the host user owner (0: root, sees all) may see.
func (s *Server) vaults(owner int) ([]helperipc.VaultInfo, error) {
	ents, err := os.ReadDir(s.cfg.VaultDir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []helperipc.VaultInfo
	unknown := false
	for _, e := range ents {
		if !policy.ValidName(e.Name()) {
			continue
		}
		m, err := readVaultMeta(s.vaultDir(e.Name()))
		if err != nil {
			if owner == 0 {
				problem := "The vault record cannot be read; preserve its files and inspect it before taking action"
				if strictjson.IsNewer(err) {
					problem = "The vault record cannot be read: " + strings.TrimPrefix(err.Error(), "vault record: ") + ". Update Scuro to use it"
				}
				out = append(out, helperipc.VaultInfo{Name: e.Name(), OwnerUID: -1, Error: problem})
			} else {
				unknown = true
			}
			continue
		}
		if !canUseVault(m, owner) {
			continue
		}
		out = append(out, s.vaultInfoLocked(e.Name(), m))
	}
	if unknown {
		out = append(out, helperipc.VaultInfo{OwnerUID: -1, Error: "Some vault records cannot be read. The host administrator can check them with sudo scuro vault ls"})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func (s *Server) vaultInfo(name string, owner int) (helperipc.VaultInfo, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, err := s.lookupVaultLocked(name, owner)
	if err != nil {
		return helperipc.VaultInfo{}, err
	}
	return s.vaultInfoLocked(name, m), nil
}

// lookupVaultLocked reads the record of the vault called name for a caller
// that wants to show it or work on it, with s.mu held. A caller other than
// root learns nothing about a vault it may not use: storage that is offline
// or damaged, a record that cannot be read and another account's vault all
// get helperipc.ErrNoVault, the same answer as no vault. Root gets the
// reason.
func (s *Server) lookupVaultLocked(name string, owner int) (*vaultMeta, error) {
	dir, err := s.resolveVault(name)
	if err != nil {
		if owner != 0 {
			return nil, helperipc.ErrNoVault
		}
		return nil, err
	}
	m, err := readVaultMeta(dir)
	if err != nil {
		if owner != 0 {
			return nil, helperipc.ErrNoVault
		}
		return nil, errors.New("vault: the record is missing or unreadable. Preserve its files and inspect them")
	}
	if !canUseVault(m, owner) {
		return nil, helperipc.ErrNoVault
	}
	return m, nil
}
func (s *Server) vaultInfoLocked(name string, m *vaultMeta) helperipc.VaultInfo {
	r, up := s.vms[name]
	attached := up && r.vault != nil
	mode := helperipc.VaultSealed
	if !m.Sealed {
		mode = helperipc.VaultPlain
	}
	v := helperipc.VaultInfo{Name: name, ID: m.ID, MiB: m.MiB, Mode: mode, OwnerUID: m.Owner, InUse: attached, Busy: s.vaultBusy[name]}
	v.Boot = m.Boot
	v.Upgrade, v.UpgradeChanges = upgradeState(m)
	if m.Pending != nil {
		v.UpgradeID = m.Pending.id()
		boot := m.Pending.Boot
		v.UpgradeBoot = &boot
	}
	v.UpgradeError = m.UpgradeError
	dir := s.vaultDir(name)
	v.Path = dir
	if st, err := os.Lstat(filepath.Join(dir, "vault.raw")); err != nil || !st.Mode().IsRegular() || st.Size() != int64(m.MiB)<<20 {
		v.Error = "The vault disk is missing or has changed; preserve the remaining files"
	}
	if m.Sealed {
		if st, err := os.Lstat(filepath.Join(dir, "tpm")); err != nil || !st.IsDir() {
			v.Error = "The matching virtual TPM state is missing; it is required to unlock this vault"
		}
	}
	if m.Sealed && !attached && v.Error == "" {
		empty, err := sealedVaultEmpty(filepath.Join(dir, "vault.raw"))
		v.Empty = err == nil && empty
	}
	return v
}

// sealedVaultEmpty distinguishes a disk that has never held a key from
// foreign, damaged or unreadable state. Only the empty disk can initialize.
func sealedVaultEmpty(raw string) (bool, error) {
	h, err := readVaultHeader(raw)
	if errors.Is(err, vaultformat.ErrEmpty) {
		return true, nil
	}
	if err != nil {
		return false, fmt.Errorf("helper: cannot read the sealed vault header: %w", err)
	}
	if h.Kind != vaultformat.KindSealed || len(h.Blob) == 0 {
		return false, errors.New("helper: the vault header does not contain a sealed key")
	}
	return false, nil
}

func recordedVaultBoot(b *vaultbackup.Boot) bool {
	return b != nil && helperipc.ValidImageName(b.Image) && knownBootDigest(b.ManifestDigest) && b.Cmdline != ""
}

// recordInitialVaultBoot persists the checked boot before the guest can seal
// a key under it. A failed first launch can retry with a different boot while
// the header is still empty.
func recordInitialVaultBoot(v *vaultPlan, boot *vaultbackup.Boot) error {
	if v == nil || !v.initializing {
		return nil
	}
	m, err := readVaultMeta(v.dir)
	if err != nil {
		return err
	}
	empty, err := sealedVaultEmpty(v.raw)
	if err != nil {
		return err
	}
	if !empty || !m.Sealed || m.Pending != nil || !recordedVaultBoot(boot) {
		return errors.New("helper: cannot record the boot for this vault initialization")
	}
	m.Boot = boot
	return writeVaultMeta(v.dir, m)
}

// errNoVaultToRemove is the one answer for a vault the caller may not know
// about: absent, another user's, unreadable, or on storage that is offline.
// The same name gets the same answer in each case. Root gets the reason.
var errNoVaultToRemove = errors.New("helper: no vault is available to remove for this account")

// removeVault deletes a vault for good: its disk and its TPM state, so the
// key is gone too. Refused while a VM of that name runs or a vault
// operation uses it. Nothing about a vault, running and busy included, is
// told to a caller before its record shows that they may use it.
func (s *Server) removeVault(name string, owner int, expected string) error {
	if !policy.ValidName(name) {
		return fmt.Errorf("helper: bad vault name %q", name)
	}
	if s.cfg.VaultDir == "" {
		return errNoVaultToRemove
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	entry := filepath.Join(s.cfg.VaultDir, name)
	if _, err := os.Lstat(entry); err != nil {
		if owner == 0 && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if owner == 0 && s.vaultBusy[name] {
			return errors.New("helper: a vault operation is in progress. Wait for it to finish")
		}
		return errNoVaultToRemove
	}
	// An offline or damaged storage location is never authority to remove
	// its location record: resolveVault fails, and nothing is removed.
	dir, err := s.resolveVault(name)
	if err != nil {
		if owner == 0 {
			return err
		}
		return errNoVaultToRemove
	}
	meta, err := readVaultMeta(dir)
	if err != nil {
		if owner == 0 {
			return fmt.Errorf("helper: the record of the vault of %s cannot be read, so its files were kept. Inspect them in %s", name, dir)
		}
		return errNoVaultToRemove
	}
	if !canUseVault(meta, owner) {
		return errNoVaultToRemove
	}
	if s.vaultBusy[name] {
		return errors.New("helper: a vault operation is in progress. Wait for it to finish")
	}
	if _, up := s.vms[name]; up {
		return fmt.Errorf("helper: %s is running. Stop it first", name)
	}
	if expected != "" && meta.ID != expected {
		return errors.New("this vault is different from the one selected for removal")
	}
	if err := os.RemoveAll(dir); err != nil {
		return err
	}
	if entry != dir {
		if err := syncVaultDir(filepath.Dir(dir)); err != nil {
			return err
		}
		if err := os.Remove(entry); err != nil {
			return err
		}
	}
	s.log.Info("vault removed", "name", name, "by_uid", owner)
	return nil
}
