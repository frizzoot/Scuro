package agent

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"
	"unsafe"

	"scuro/internal/tpm"
	"scuro/internal/vaultformat"
)

// MountVault sets up the VM's vault disk, if it has one, and mounts it at
// /vault, owned by the workload user. In seal mode the key is made here the
// first time and sealed into the vTPM; every later boot unseals it, and a
// boot that differs from the first (the PCR no longer matches) cannot, so the
// workload does not start. It never formats a disk whose header it does not
// understand. The caller commits an updated header after the boot has
// finished preparing and launched its workload.
func MountVault(m *Measurer, cmdline string, uid, gid int) (commit func() error, err error) {
	disk, err := FindBySerial(vaultSerial)
	if err != nil {
		return nil, missingVault(cmdline, err)
	}
	mode := ParseVaultMode(cmdline)
	head, err := readVaultHeader(disk)
	fresh := errors.Is(err, errVaultEmpty)
	if err != nil && !fresh {
		return nil, err
	}
	want := uint32(vaultKindSealed)
	if mode == VaultPlain {
		want = vaultKindPlain
	}
	if !fresh && head.kind != want {
		return nil, fmt.Errorf("vault: this vault was made %s, but the policy now says %s. Refusing to change it. Restore the original protection setting to keep using this data", kindName(head.kind), kindName(want))
	}

	var dev string
	var newBlob []byte
	switch mode {
	case VaultSeal:
		if m == nil {
			return nil, errors.New("vault: needs the virtual TPM to hold its key, but this VM has none (policy boot.tpm, or install swtpm)")
		}
		if err := m.MeasureVault(cmdline); err != nil {
			return nil, err
		}
		if up, updev, uerr := findUpgrade(); uerr != nil {
			return nil, uerr
		} else if up != nil {
			return nil, finishUpgrade(*up, updev, disk, head, fresh, m)
		}
		key := make([]byte, scratchKeySize)
		defer wipe(key)
		if fresh {
			if _, err := rand.Read(key); err != nil {
				return nil, fmt.Errorf("vault: random key: %w", err)
			}
			if newBlob, err = m.SealKey(key); err != nil {
				return nil, fmt.Errorf("vault: sealing the key: %w", err)
			}
		} else {
			k, changed, err := openVaultKey(&head, m)
			if errors.Is(err, tpm.ErrLocked) {
				return nil, errors.New("vault: LOCKED. The kernel command line, agent or workload of this boot differ from the boot that created the vault, or this is another TPM. The data stays encrypted. The workload does not start")
			}
			if err != nil {
				return nil, fmt.Errorf("vault: unsealing the key: %w", err)
			}
			if len(k) != scratchKeySize {
				return nil, errors.New("vault: unsealed key has the wrong size")
			}
			copy(key, k)
			wipe(k)
			if changed {
				commit = func() error { return writeVaultHeader(disk, head) }
			}
		}
		dev, err = openMapped(vaultDMName, disk, vaultHeaderSectors, func(ma, mi uint32, sectors uint64) (string, []byte, error) {
			p, err := cryptParamsAt(key, ma, mi, vaultHeaderSectors, sectors)
			return "crypt", p, err
		})
		if err != nil {
			return nil, fmt.Errorf("vault encryption: %w", err)
		}
	default:
		if up, _, uerr := findUpgrade(); uerr != nil || up != nil {
			return nil, errors.New("vault: an upgrade was requested, but this vault is not sealed. The workload does not start")
		}
		dev, err = openMapped(vaultDMName, disk, vaultHeaderSectors, func(ma, mi uint32, sectors uint64) (string, []byte, error) {
			return "linear", []byte(fmt.Sprintf("%d:%d %d", ma, mi, vaultHeaderSectors)), nil
		})
		if err != nil {
			return nil, err
		}
	}

	if fresh {
		if err := makeExt4(dev, uid, gid); err != nil {
			return nil, fmt.Errorf("mkfs vault: %w", err)
		}
		// The header goes last: a disk that has one is formatted and keyed.
		h := vaultHeader{kind: want, blob: newBlob}
		if err := writeVaultHeader(disk, h); err != nil {
			return nil, err
		}
	}
	if err := syscall.Mount(dev, "/vault", "ext4", syscall.MS_NOSUID|syscall.MS_NODEV, ""); err != nil {
		return nil, fmt.Errorf("mount vault: %w", err)
	}
	state := "existing"
	if fresh {
		state = "new"
	} else if err := growVaultFS(dev, "/vault"); err != nil {
		Logf("WARNING: the vault's file system was not grown into new space: %v", err)
	}
	if mode == VaultSeal {
		Logf("vault: %s vault mounted at /vault (%s, key sealed to the vTPM, PCR %d)", state, scratchCipher, VaultPCR)
	} else {
		Logf("vault: %s vault mounted at /vault, NOT encrypted (policy opt-out); data reaches the host disk in plain text", state)
	}
	return commit, nil
}

// A requested disk must not silently become an absent optional feature.
func missingVault(cmdline string, err error) error {
	for _, field := range strings.Fields(cmdline) {
		if strings.HasPrefix(field, vaultCmdlineKey+"=") {
			return fmt.Errorf("vault: the configured vault device is unavailable. The workload will not start: %w", err)
		}
	}
	if !os.IsNotExist(err) {
		return fmt.Errorf("vault: finding the vault device: %w", err)
	}
	return nil
}

func kindName(k uint32) string {
	if k == vaultKindSealed {
		return "encrypted and sealed"
	}
	return "unencrypted"
}

func readVaultHeader(disk string) (vaultHeader, error) {
	f, err := os.Open(disk)
	if err != nil {
		return vaultHeader{}, err
	}
	defer f.Close()
	b := make([]byte, vaultHeaderSize)
	if _, err := f.ReadAt(b, 0); err != nil {
		return vaultHeader{}, fmt.Errorf("vault: reading the header: %w", err)
	}
	return decodeVaultHeader(b)
}

func writeVaultHeader(disk string, h vaultHeader) error {
	b, err := h.encode()
	if err != nil {
		return err
	}
	f, err := os.OpenFile(disk, os.O_WRONLY|syscall.O_DSYNC, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := f.WriteAt(b, 0); err != nil {
		return fmt.Errorf("vault: writing the header: %w", err)
	}
	return f.Sync()
}

// findUpgrade reads the upgrade disk, if the host attached one. A disk that
// is there but cannot be understood is an error: the host asked for
// maintenance, so the workload must not start.
func findUpgrade() (*vaultformat.Upgrade, string, error) {
	dev, err := FindBySerial(vaultformat.UpgradeSerial)
	if os.IsNotExist(err) {
		return nil, "", nil
	}
	if err != nil {
		return nil, "", fmt.Errorf("vault: finding the upgrade disk: %w", err)
	}
	f, err := os.Open(dev)
	if err != nil {
		return nil, "", fmt.Errorf("vault: upgrade disk: %w", err)
	}
	defer f.Close()
	b := make([]byte, vaultformat.UpgradeDiskSize)
	if _, err := io.ReadFull(f, b); err != nil {
		return nil, "", fmt.Errorf("vault: reading the upgrade disk: %w", err)
	}
	up, err := vaultformat.DecodeUpgrade(b)
	if err != nil {
		return nil, "", fmt.Errorf("%w. The workload does not start", err)
	}
	return &up, dev, nil
}

// finishUpgrade serves the request, writes the header first (so an answer
// of done is never ahead of the disk) and then the answer, and ends the boot.
func finishUpgrade(up vaultformat.Upgrade, updev, disk string, head vaultHeader, fresh bool, m *Measurer) error {
	answer, newHead := serveUpgrade(up, head, fresh, m)
	if newHead != nil {
		if err := writeVaultHeader(disk, *newHead); err != nil {
			answer.Done, answer.Error = false, "writing the vault header failed"
		}
	}
	b, err := answer.Encode()
	if err == nil {
		var f *os.File
		if f, err = os.OpenFile(updev, os.O_WRONLY|syscall.O_DSYNC, 0); err == nil {
			_, err = f.WriteAt(b, 0)
			if serr := f.Sync(); err == nil {
				err = serr
			}
			f.Close()
		}
	}
	if err != nil {
		return fmt.Errorf("vault: writing the upgrade answer: %w", err)
	}
	if answer.Done {
		Logf("vault: upgrade step %q done", answer.Mode)
	} else {
		Logf("vault: upgrade step %q refused: %s", answer.Mode, answer.Error)
	}
	return ErrVaultMaintenance
}

// growVaultFS makes the vault's ext4 as big as its device, which is bigger
// than the file system after the host grew the disk (a larger vault_mib).
// The kernel does it online and does nothing when they match.
func growVaultFS(dev, mount string) error {
	d, err := os.Open(dev)
	if err != nil {
		return err
	}
	var bytes uint64
	_, _, e := syscall.Syscall(syscall.SYS_IOCTL, d.Fd(), blkGetSize64, uintptr(unsafe.Pointer(&bytes)))
	d.Close()
	if e != 0 {
		return e
	}
	var before syscall.Statfs_t
	if err := syscall.Statfs(mount, &before); err != nil {
		return err
	}
	blocks := bytes / uint64(before.Bsize)
	m, err := os.Open(mount)
	if err != nil {
		return err
	}
	defer m.Close()
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, m.Fd(), ext4IocResizeFS, uintptr(unsafe.Pointer(&blocks))); e != 0 {
		return e
	}
	var after syscall.Statfs_t
	if err := syscall.Statfs(mount, &after); err == nil && after.Blocks > before.Blocks {
		Logf("vault: grown from %s to %s", mib(int64(before.Blocks)*int64(before.Bsize)), mib(int64(after.Blocks)*int64(after.Bsize)))
	}
	return nil
}

const (
	blkGetSize64    = 0x80081272 // BLKGETSIZE64
	ext4IocResizeFS = 0x40086610 // EXT4_IOC_RESIZE_FS
)
