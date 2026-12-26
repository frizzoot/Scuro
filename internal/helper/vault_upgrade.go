package helper

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"scuro/internal/helperipc"
	"scuro/internal/imagesig"
	"scuro/internal/policy"
	"scuro/internal/tpm"
	"scuro/internal/vaultbackup"
	"scuro/internal/vaultformat"
)

// An approved upgrade moves a sealed vault's key to another boot of the same
// image name (a new build, or changed settings) in three boots:
//
//  1. measure: the new boot reports its vault measurements and powers off.
//     The helper checks the report against the command line it composed
//     itself and keeps the resulting value as the pending target.
//  2. reseal: the boot the vault is sealed to now opens the key inside the
//     guest, seals it also to that target and powers off.
//  3. the next ordinary start of the new boot opens the second blob, and the
//     helper then records the new boot as the vault's.
//
// The target never comes from the daemon: it is computed here from a signed
// image this helper booted. The key never leaves the guest. Until step 3
// succeeds the old boot still opens the vault, so a failed upgrade changes
// nothing.

// vaultPending is an upgrade in progress, kept in the vault record.
type vaultPending struct {
	Boot   vaultbackup.Boot `json:"boot"`   // the boot the key is moving to
	Target string           `json:"target"` // its PCR value, hex
	Ready  bool             `json:"ready"`  // the key is sealed to Target too
}

func (p *vaultPending) id() string {
	sum := sha256.Sum256([]byte(p.Boot.ManifestDigest + "\n" + p.Boot.Cmdline + "\n" + p.Target))
	return hex.EncodeToString(sum[:])
}

const upgradeDiskName = "upgrade.raw"

// vaultBootForStart keeps an existing sealed machine on its recorded boot
// until a target has both been measured and had its key sealed.
func (s *Server) vaultBootForStart(p *policy.Policy, image string, owner int, previous bool) (*vaultbackup.Boot, error) {
	if p.Resources.VaultMiB == 0 || p.Resources.VaultSeal != "" {
		if previous {
			return nil, errors.New("helper: recovery requires a sealed vault")
		}
		return nil, nil
	}
	m, err := readVaultMeta(s.vaultDir(p.Name))
	if !previous && errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("helper: vault %s: %w", p.Name, err)
	}
	if !canUseVault(m, owner) {
		return nil, fmt.Errorf("helper: the vault of %s belongs to another user", p.Name)
	}
	if !m.Sealed {
		return nil, errors.New("helper: this vault is unencrypted. Use its original protection setting")
	}
	empty, err := sealedVaultEmpty(filepath.Join(s.vaultDir(p.Name), "vault.raw"))
	if err != nil {
		return nil, err
	}
	if empty && !previous {
		return nil, nil
	}
	if empty || !recordedVaultBoot(m.Boot) {
		return nil, fmt.Errorf("helper: the sealed vault of %s has no usable boot record. Preserve the disk and TPM state and run scuro vault recover-boot with the original boot, or restore a verified backup", p.Name)
	}
	if m.Boot.Image != image {
		return nil, fmt.Errorf("helper: the vault of %s requires image %s", p.Name, m.Boot.Image)
	}
	ready := m.Pending != nil && m.Pending.Ready
	if previous {
		if m.Pending == nil {
			return nil, fmt.Errorf("helper: %s has no pending boot to recover from", p.Name)
		}
		h, err := readVaultHeader(filepath.Join(s.vaultDir(p.Name), "vault.raw"))
		if err != nil {
			return nil, fmt.Errorf("helper: cannot check the original key of %s: %w", p.Name, err)
		}
		if h.Kind != vaultformat.KindSealed || len(h.Blob) == 0 ||
			(ready && len(h.Next) == 0 && m.Pending.Boot.Cmdline != m.Boot.Cmdline) {
			return nil, fmt.Errorf("helper: the previous key for %s is unavailable. Use the current boot or restore a pre-upgrade backup", p.Name)
		}
		return m.Boot, nil
	}
	if ready {
		return &m.Pending.Boot, nil
	}
	return m.Boot, nil
}

// vaultRecoveryMeta admits an explicit maintenance boot for an initialized
// vault whose original boot record is absent or unusable.
func (s *Server) vaultRecoveryMeta(name string, owner int) (*vaultMeta, error) {
	dir := s.vaultDir(name)
	m, err := readVaultMeta(dir)
	if err != nil {
		return nil, err
	}
	if !canUseVault(m, owner) {
		return nil, errors.New("helper: this vault belongs to another user")
	}
	if !m.Sealed || recordedVaultBoot(m.Boot) || m.Pending != nil {
		return nil, errors.New("helper: boot record recovery requires a sealed vault with an incomplete record and no pending upgrade")
	}
	h, err := readVaultHeader(filepath.Join(dir, "vault.raw"))
	if err != nil || h.Kind != vaultformat.KindSealed || len(h.Blob) == 0 || len(h.Next) != 0 || !h.Upgradable {
		return nil, errors.New("helper: this vault needs manual recovery. Keep the disk, TPM state and any backup")
	}
	return m, nil
}

// recoveryVaultHeader uses the same reseal protocol as an ordinary upgrade,
// but the guest only sees this disposable header. It never sees the vault
// data or the original TPM state.
func recoveryVaultHeader(source, runDir string, uid int) (string, error) {
	h, err := readVaultHeader(source)
	if err != nil || h.Kind != vaultformat.KindSealed || len(h.Blob) == 0 || len(h.Next) != 0 || !h.Upgradable {
		return "", errors.New("helper: cannot copy an initialized vault header for recovery")
	}
	data, err := h.Encode()
	if err != nil {
		return "", err
	}
	dest := filepath.Join(runDir, "recovery-vault.raw")
	if err := writeVaultFile(dest, data); err != nil {
		return "", err
	}
	return dest, os.Chown(dest, uid, uid)
}

// recoveryTPMState lets the maintenance guest prove the key opens
// using a disposable copy of the original virtual TPM state.
func recoveryTPMState(source, runDir string, uid int) (string, error) {
	files, err := readVaultState(source)
	if err != nil {
		return "", fmt.Errorf("helper: cannot copy the vault TPM state: %w", err)
	}
	defer vaultbackup.ClearState(files)
	dir := filepath.Join(runDir, "recovery-tpm")
	if err := os.Mkdir(dir, 0o700); err != nil {
		return "", err
	}
	for _, f := range files {
		if err := writeVaultFile(filepath.Join(dir, f.Name), f.Data); err != nil {
			return "", err
		}
	}
	if err := chownTree([]string{dir}, uid); err != nil {
		return "", err
	}
	return dir, nil
}

// vaultUpgradeMeta checks that the vault of name can take part in an upgrade
// step and returns its record.
func (s *Server) vaultUpgradeMeta(name, image, mode string, owner int) (*vaultMeta, error) {
	m, err := readVaultMeta(s.vaultDir(name))
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("helper: %s has no vault to upgrade", name)
	}
	if err != nil {
		return nil, fmt.Errorf("helper: vault %s: %w", name, err)
	}
	if !canUseVault(m, owner) {
		return nil, fmt.Errorf("helper: the vault of %s belongs to another user, and only its owner or root may use it", name)
	}
	if !m.Sealed {
		return nil, fmt.Errorf("helper: the vault of %s is not encrypted, so it opens for any boot and needs no upgrade", name)
	}
	if !recordedVaultBoot(m.Boot) {
		return nil, fmt.Errorf("helper: the sealed vault of %s has no usable boot record. Run scuro vault recover-boot with the original boot before upgrading", name)
	}
	if m.Boot.Image != image {
		return nil, fmt.Errorf("helper: the vault of %s is sealed to image %s. An upgrade moves it to a newer build of that image, not to %s", name, m.Boot.Image, image)
	}
	h, err := readVaultHeader(filepath.Join(s.vaultDir(name), "vault.raw"))
	if errors.Is(err, vaultformat.ErrEmpty) {
		return nil, fmt.Errorf("helper: the vault of %s has no key yet. The next start of the VM makes one for the current kernel and image, so it needs no upgrade", name)
	}
	if err != nil {
		return nil, fmt.Errorf("helper: vault %s: %w", name, err)
	}
	if h.Kind != vaultformat.KindSealed || len(h.Blob) == 0 || !h.Upgradable {
		return nil, fmt.Errorf("helper: the vault of %s was made by a guest agent from before upgrades. Rebuild its image and start it once, or move the data with a backup", name)
	}
	if mode == vaultformat.UpgradeReseal && (m.Pending == nil || m.Pending.Target == "") {
		return nil, fmt.Errorf("helper: the vault of %s has no measured upgrade target. Plan the upgrade first", name)
	}
	if m.keyMoved(h) {
		return nil, fmt.Errorf("helper: the last upgrade of the vault of %s is not finished. Start the VM once, then stop it", name)
	}
	return m, nil
}

// keyMoved reports whether the guest has made the key of a pending upgrade the
// only one, while the record still names the earlier boot.
func (m *vaultMeta) keyMoved(h vaultformat.Header) bool {
	return m.Boot != nil && m.Pending != nil && m.Pending.Ready && len(h.Blob) != 0 && len(h.Next) == 0 &&
		m.Pending.Boot.Cmdline != m.Boot.Cmdline
}

// recordMovedVaults runs before the helper serves requests, when no VM is
// running. The record of a vault follows its key when the VM exits, so a host
// that lost power during the first run after an upgrade left the old record.
// Neither boot could be used once the image has a newer release: the start
// would be refused as too old, and another upgrade as one too many.
func (s *Server) recordMovedVaults() {
	ents, err := os.ReadDir(s.cfg.VaultDir)
	if err != nil {
		return
	}
	for _, e := range ents {
		if !policy.ValidName(e.Name()) {
			continue
		}
		dir, err := s.resolveVault(e.Name())
		if err != nil {
			continue
		}
		m, err := readVaultMeta(dir)
		if err != nil || !m.Sealed || m.Pending == nil {
			continue
		}
		if h, err := readVaultHeader(filepath.Join(dir, "vault.raw")); err != nil || !m.keyMoved(h) {
			continue
		}
		boot := m.Pending.Boot
		m.Boot, m.Pending, m.UpgradeError = &boot, nil, ""
		if err := writeVaultMeta(dir, m); err != nil {
			s.log.Error("vault upgrade: could not update the vault record", "vault", e.Name(), "err", err)
			continue
		}
		s.log.Info("vault upgrade completed", "vault", e.Name(), "image", boot.Image, "manifest", boot.ManifestDigest)
	}
}

// loadVaultBootImage loads the exact signed image generation a vault is
// sealed to: the installed image when it still is that build, otherwise the
// copy the helper kept when the VM last ran it.
func (s *Server) loadVaultBootImage(image, digest string, keys []imagesig.PublicKey) (*Image, error) {
	img, err := LoadImage(s.cfg.ImagesDir, image, s.cfg.requireRoot(), keys)
	if err == nil && img.ManifestDigest == digest {
		return img, nil
	}
	pins := filepath.Join(s.cfg.ImagesDir, ".pins")
	ents, rerr := os.ReadDir(pins)
	if rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
		return nil, rerr
	}
	for _, e := range ents {
		if !e.IsDir() || !strings.HasPrefix(e.Name(), "vm-") {
			continue
		}
		dir := filepath.Join(pins, e.Name())
		data, err := readOwned(filepath.Join(dir, "manifest.json"), 64<<10, s.cfg.requireRoot())
		if err != nil {
			continue
		}
		sum := sha256.Sum256(data)
		if "sha256:"+hex.EncodeToString(sum[:]) != digest {
			continue
		}
		// The same checks as an installed image: signature, kernel hash, ownership.
		if img, err := loadImageDir(dir, image, s.cfg.requireRoot(), keys); err == nil && img.ManifestDigest == digest && img.Disk == nil {
			return img, nil
		}
	}
	return nil, fmt.Errorf("helper: the vault's image build (%s, %s) is missing or cannot be verified. Restore the signed build with scuro vault image or restore a backup", image, digest)
}

// writeUpgradeDisk makes the disk that carries the request into the guest.
func writeUpgradeDisk(v *vaultPlan, up vaultformat.Upgrade, uid int) (string, error) {
	b, err := up.Encode()
	if err != nil {
		return "", err
	}
	path := filepath.Join(v.dir, upgradeDiskName)
	if err := ignoreMissing(os.Remove(path)); err != nil {
		return path, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return path, err
	}
	_, err = f.Write(b)
	if err == nil {
		err = f.Chown(uid, uid)
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return path, err
}

// readUpgradeDisk reads the guest's answer. The guest wrote it: every field
// is untrusted.
func readUpgradeDisk(dir string) (vaultformat.Upgrade, error) {
	f, err := os.OpenFile(filepath.Join(dir, upgradeDiskName), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return vaultformat.Upgrade{}, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() != vaultformat.UpgradeDiskSize {
		return vaultformat.Upgrade{}, errors.New("vault upgrade: the answer is not a regular file of the expected size")
	}
	b, err := io.ReadAll(io.LimitReader(f, vaultformat.UpgradeDiskSize))
	if err != nil {
		return vaultformat.Upgrade{}, err
	}
	return vaultformat.DecodeUpgrade(b)
}

// measuredTarget checks a guest's measure answer against the command line
// this helper booted it with and returns the PCR value that boot reaches.
// The agent and workload hashes are the guest's word, but they describe
// files inside the image's dm-verity root, whose hash is in the command line
// the helper composed from the signed manifest.
func measuredTarget(up vaultformat.Upgrade, cmdline string) (string, error) {
	if up.Mode != vaultformat.UpgradeMeasure || !up.Done {
		if up.Error != "" {
			return "", fmt.Errorf("the guest refused: %s", up.Error)
		}
		return "", errors.New("the guest did not answer. Its agent may be from before upgrades (rebuild the image)")
	}
	want := vaultformat.Events(cmdline, "", "")
	if len(up.Events) != len(want) {
		return "", errors.New("the guest's answer has the wrong shape")
	}
	for i, e := range up.Events {
		if e.Name != want[i].Name || len(e.Value) > 16<<10 {
			return "", errors.New("the guest's answer has the wrong shape")
		}
		if i > 0 {
			if b, err := hex.DecodeString(e.Value); err != nil || len(b) != sha256.Size {
				return "", errors.New("the guest's answer has the wrong shape")
			}
		}
	}
	if up.Events[0].Value != want[0].Value {
		return "", errors.New("the guest measured another command line than the one it was started with")
	}
	var events []tpm.Event
	for _, e := range up.Events {
		events = append(events, tpm.Event{Name: e.Name, Value: e.Value})
	}
	v := tpm.Replay(events)
	return hex.EncodeToString(v[:]), nil
}

// finishVaultUpgrade runs when a VM with a vault has exited: it reads what a
// maintenance boot answered, or notices that an ordinary boot completed a
// pending upgrade, and updates the vault record.
func (s *Server) finishVaultUpgrade(v *vaultPlan) {
	if v == nil || (v.upgrade == "" && !v.completing) {
		return
	}
	var up vaultformat.Upgrade
	var uerr error
	if v.upgrade != "" {
		up, uerr = readUpgradeDisk(v.dir)
		os.Remove(filepath.Join(v.dir, upgradeDiskName))
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	m, err := readVaultMeta(v.dir)
	if err != nil {
		s.log.Error("vault upgrade: could not read the vault record", "err", err)
		return
	}
	h, herr := readVaultHeader(v.raw)
	switch {
	case v.upgrade == vaultformat.UpgradeMeasure:
		target, err := "", uerr
		if err == nil {
			target, err = measuredTarget(up, v.newBoot.Cmdline)
		}
		if err != nil {
			m.UpgradeError = err.Error()
		} else {
			m.Pending = &vaultPending{Boot: *v.newBoot, Target: target}
			m.UpgradeError = ""
		}
	case v.upgrade == helperipc.VaultRecoverBoot:
		if recordedVaultBoot(m.Boot) || m.Pending != nil || !recordedVaultBoot(v.newBoot) {
			return
		}
		switch {
		case uerr != nil:
			m.UpgradeError = uerr.Error()
		case up.Mode != vaultformat.UpgradeReseal || !up.Done || up.Target != v.recoveryTarget || up.Error != "":
			m.UpgradeError = "the original boot did not open the vault key"
			if up.Error != "" {
				m.UpgradeError += ": " + up.Error
			}
		default:
			copyHeader, err := readVaultHeader(v.recoveryDisk)
			if err != nil || herr != nil || copyHeader.Kind != vaultformat.KindSealed ||
				h.Kind != vaultformat.KindSealed || len(h.Next) != 0 || len(copyHeader.Next) == 0 ||
				!bytes.Equal(h.Blob, copyHeader.Blob) {
				m.UpgradeError = "the recovery key proof could not be verified"
			} else {
				m.Boot, m.UpgradeError = v.newBoot, ""
			}
		}
	case v.upgrade == vaultformat.UpgradeReseal:
		if m.Pending == nil {
			return
		}
		m.UpgradeError = ""
		switch {
		case uerr != nil:
			m.UpgradeError = uerr.Error()
		case up.Mode != vaultformat.UpgradeReseal || !up.Done:
			m.UpgradeError = "the guest did not move the key"
			if up.Error != "" {
				m.UpgradeError = "the guest refused: " + up.Error
			}
		case up.Target != m.Pending.Target || herr != nil || len(h.Next) == 0:
			m.UpgradeError = "the vault header does not hold the new key"
		default:
			m.Pending.Ready = true
		}
	case v.completing:
		// Re-signing an identical boot does not change its TPM measurements.
		// Otherwise the agent must have committed the new sealed key.
		if m.Pending == nil || !m.Pending.Ready || herr != nil || len(h.Blob) == 0 ||
			(len(h.Next) != 0 && m.Pending.Boot.Cmdline != m.Boot.Cmdline) {
			return
		}
		boot := m.Pending.Boot
		m.Boot, m.Pending, m.UpgradeError = &boot, nil, ""
		s.log.Info("vault upgrade completed", "image", boot.Image, "manifest", boot.ManifestDigest)
	}
	if m.UpgradeError != "" {
		s.log.Warn("vault upgrade step failed", "step", v.upgrade, "why", m.UpgradeError)
	}
	if err := writeVaultMeta(v.dir, m); err != nil {
		s.log.Error("vault upgrade: could not update the vault record", "err", err)
	}
}

// writeVaultMeta replaces the vault record atomically.
func writeVaultMeta(dir string, m *vaultMeta) error {
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".meta-*")
	if err != nil {
		return err
	}
	name := f.Name()
	defer os.Remove(name)
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(name, filepath.Join(dir, "vault.json"))
	}
	if err == nil {
		err = syncVaultDir(dir)
	}
	return err
}

// upgradeState is VaultInfo.Upgrade for a vault record.
func upgradeState(m *vaultMeta) (state string, changes []string) {
	if m.Pending == nil {
		return "", nil
	}
	state = helperipc.VaultUpgradePlanned
	if m.Pending.Ready {
		state = helperipc.VaultUpgradeReady
	}
	if m.Boot != nil {
		changes = vaultformat.BootDiff(m.Boot.Cmdline, m.Pending.Boot.Cmdline)
		if len(changes) == 0 && m.Boot.ManifestDigest != m.Pending.Boot.ManifestDigest {
			changes = []string{"signed image manifest"}
		}
	}
	return state, changes
}

// VaultNeedingImage names an encrypted vault under vaultsDir whose recorded
// boot (or pending upgrade) is the image build with this manifest digest,
// and the image name that vault records for it.
func VaultNeedingImage(vaultsDir, digest string) (vault, image string) {
	ents, err := os.ReadDir(vaultsDir)
	if err != nil {
		return "", ""
	}
	for _, e := range ents {
		if !policy.ValidName(e.Name()) {
			continue
		}
		dir, err := resolveVault(vaultsDir, e.Name(), true)
		if err != nil {
			continue
		}
		m, err := readVaultMeta(dir)
		if err != nil || !m.Sealed {
			continue
		}
		if m.Boot != nil && m.Boot.ManifestDigest == digest {
			return e.Name(), m.Boot.Image
		}
		if m.Pending != nil && m.Pending.Boot.ManifestDigest == digest {
			return e.Name(), m.Pending.Boot.Image
		}
	}
	return "", ""
}

// VerifyImageDir checks the native image called name in dir exactly as a
// start would (signature under keys, kernel hash, ownership) and returns its
// manifest digest.
func VerifyImageDir(dir, name string, requireRoot bool, keys []imagesig.PublicKey) (string, error) {
	img, err := loadImageDir(dir, name, requireRoot, keys)
	if err != nil {
		return "", err
	}
	if img.Disk != nil {
		return "", errors.New("native bundles cannot contain imported disks")
	}
	return img.ManifestDigest, nil
}
