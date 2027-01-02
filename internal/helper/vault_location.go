package helper

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"scuro/internal/atomicdir"
	"scuro/internal/digest"
	"scuro/internal/fit"
	"scuro/internal/helperipc"
	"scuro/internal/policy"
	"scuro/internal/vaultbackup"
)

// The canonical entry is either the original directory or a root-only
// location record. An older helper sees a non-directory and refuses it.
// No symlink or path in a guest policy can redirect helper operations.
type vaultLocation struct {
	Mount  string `json:"mount,omitempty"`
	Parent string `json:"parent"`
	ID     string `json:"id"`
}

func checkVaultParent(parent string, root bool) error {
	if !filepath.IsAbs(parent) || filepath.Clean(parent) != parent || parent == "/" || len(parent) > 3000 || strings.ContainsAny(parent, "\r\n\x00") {
		return errors.New("vault: use a clean absolute path to an existing storage directory")
	}
	// Check ancestors before following the next component.
	var dirs []string
	for p := parent; p != "/"; p = filepath.Dir(p) {
		if !root && p == os.TempDir() {
			break
		}
		dirs = append(dirs, p)
	}
	for i := len(dirs) - 1; i >= 0; i-- {
		p := dirs[i]
		if err := checkOwned(p, true, root); err != nil {
			return storageOwnerError(p, err)
		}
		if root {
			st, err := os.Lstat(p)
			if err != nil {
				return err
			}
			if st.Mode().Perm()&0001 == 0 {
				return fmt.Errorf("vault: the VM cannot reach the storage, because %s has no execute permission for other users", p)
			}
		}
		if _, err := os.Lstat(filepath.Join(p, "vault.json")); !errors.Is(err, os.ErrNotExist) {
			return errors.New("vault: the storage directory cannot be inside a vault")
		}
	}
	return nil
}

// storageOwnerError says why a directory above vault storage is refused, and
// what every such directory must be. checkOwned names the directory in err.
func storageOwnerError(p string, err error) error {
	const rule = ". Every directory above vault storage must belong to root and be writable only by root"
	msg := err.Error()
	switch {
	case strings.HasSuffix(msg, ": writable by group or others"):
		return errors.New("vault: " + p + " is writable by group or others" + rule)
	case strings.HasSuffix(msg, ": not owned by root"):
		return errors.New("vault: " + p + " does not belong to root" + rule)
	}
	return err
}

// Require a filesystem boundary at the requested mount, regardless of
// directory naming. A systemd ReadWritePaths bind by itself changes the
// mount ID but not st_dev. Never infer a mounted drive from that bind.
func checkVaultMountRoot(parent, mount string) error {
	if mount == "" {
		mount = parent
	}
	if !filepath.IsAbs(mount) || filepath.Clean(mount) != mount || (mount != "/" && mount != parent && !strings.HasPrefix(parent, mount+"/")) {
		return errors.New("vault: -mount must be a clean absolute path containing the storage directory")
	}
	var target, root, above syscall.Stat_t
	if err := syscall.Stat(mount, &root); err != nil {
		return err
	}
	if mount != "/" {
		if err := syscall.Stat(filepath.Dir(mount), &above); err != nil {
			return err
		}
		if root.Dev == above.Dev {
			return fmt.Errorf("vault: expected a separate filesystem at %s. Check the drive or specify its mount point with -mount", mount)
		}
	}
	if err := syscall.Stat(parent, &target); err != nil {
		return err
	}
	if target.Dev != root.Dev {
		return fmt.Errorf("vault: %s is not on the filesystem mounted at %s", parent, mount)
	}
	return nil
}

var errVaultUnavailable = errors.New("vault storage unavailable")

func resolveVault(base, name string, root bool) (string, error) {
	entry := filepath.Join(base, name)
	st, err := os.Lstat(entry)
	if errors.Is(err, os.ErrNotExist) || err == nil && st.IsDir() {
		return entry, nil
	}
	if err != nil {
		return "", err
	}
	data, err := readOwned(entry, 16384, root)
	if err != nil {
		return "", err
	}
	var loc vaultLocation
	if vaultbackup.Decode(data, &loc) != nil || loc.ID == "" || loc.Parent == base {
		return "", errors.New("vault: invalid storage location record")
	}
	if err := checkVaultParent(loc.Parent, root); err != nil {
		return "", fmt.Errorf("%w: check the storage mount for %s: %v", errVaultUnavailable, name, err)
	}
	if err := checkVaultMountRoot(loc.Parent, loc.Mount); err != nil {
		return "", fmt.Errorf("%w for %s: %v", errVaultUnavailable, name, err)
	}
	dir := filepath.Join(loc.Parent, name)
	if err := checkOwned(dir, true, root); err != nil {
		return "", fmt.Errorf("%w: check the storage mount for %s: %v", errVaultUnavailable, name, err)
	}
	m, err := readVaultMeta(dir)
	if err != nil || m.ID != loc.ID {
		return "", fmt.Errorf("%w: missing or incorrect backing vault for %s. Check the storage mount", errVaultUnavailable, name)
	}
	return dir, nil
}

// Do not attach a drive that came online after the startup ownership
// inventory. Recheck its files and any interrupted UID cleanup on restart.
func (s *Server) checkVaultOnline(name string) error {
	if s.offlineVaults[name] {
		return fmt.Errorf("vault: storage for %s was unavailable at startup. Restore the mount and restart the helper with all VMs stopped", name)
	}
	return nil
}

func (s *Server) resolveVault(name string) (string, error) {
	if err := s.checkVaultOnline(name); err != nil {
		return "", err
	}
	return resolveVault(s.cfg.VaultDir, name, s.cfg.requireRoot())
}

// Only used by readers which already reject non-directory entries. On a
// missing mount return the location record itself, never an empty path.
func (s *Server) vaultDir(name string) string {
	dir, err := s.resolveVault(name)
	if err != nil {
		return filepath.Join(s.cfg.VaultDir, name)
	}
	return dir
}

// placeVault is reachable only on an authenticated root connection, never
// through the daemon. Claim the same stopped-VM exclusion as backup/restore.
func (s *Server) placeVault(q helperipc.VaultPlacement) (string, error) {
	base := s.cfg.VaultDir
	if err := helperipc.HostChange(); err != nil {
		return "", fmt.Errorf("vault: %w", err)
	}
	if !policy.ValidName(q.Name) || !filepath.IsAbs(base) || q.Owner < 0 {
		return "", errors.New("vault: invalid name, owner or host state")
	}
	if q.Create && (q.MiB < 16 || int64(q.MiB) > vaultbackup.MaxDisk>>20) {
		return "", errors.New("vault: size must be between 16 and 1048576 MiB")
	}
	if !q.Create && (q.MiB != 0 || q.Owner != 0) {
		return "", errors.New("vault: a move cannot change the size or the owner")
	}
	if q.Parent == "default" {
		q.Parent = base
	}
	if q.Parent == base && q.Create {
		return "", errors.New("vault: use an external directory or let the first boot create the default vault")
	}
	if err := checkVaultParent(q.Parent, s.cfg.requireRoot()); err != nil {
		return "", err
	}
	if q.Parent == base {
		if q.Mount != "" {
			return "", errors.New("vault: -mount applies only to custom storage")
		}
	} else {
		if err := checkVaultMountRoot(q.Parent, q.Mount); err != nil {
			return "", err
		}
	}
	if q.Parent != base && (strings.HasPrefix(q.Parent, base+"/") || strings.HasPrefix(base, q.Parent+"/")) {
		return "", errors.New("vault: choose a directory outside the default vault directory")
	}
	done, err := s.claimVaultOperation(q.Name, 0, q.Create)
	if err != nil {
		return "", err
	}
	defer done()
	entry := filepath.Join(base, q.Name)
	dest := filepath.Join(q.Parent, q.Name)
	src, err := s.resolveVault(q.Name)
	if err != nil {
		return "", err
	}
	if src == dest {
		return "", errors.New("vault: already at that location")
	}
	if dest != entry {
		if _, err := os.Lstat(dest); !errors.Is(err, os.ErrNotExist) {
			return "", errors.New("vault: the destination already exists or cannot be read. Nothing was changed")
		}
	}
	var meta *vaultMeta
	if !q.Create {
		if err := checkVaultMount(src); err != nil {
			return "", err
		}
		meta, err = readVaultMeta(src)
		if err != nil {
			return "", err
		}
		if meta.ID == "" || meta.Pending != nil || !meta.Sealed {
			return "", errors.New("vault: only an encrypted vault without an unfinished upgrade can move")
		}
		q.MiB = meta.MiB
	}
	var fs syscall.Statfs_t
	if err := syscall.Statfs(q.Parent, &fs); err != nil {
		return "", err
	}
	if fs.Flags&1 != 0 {
		return "", errors.New("vault: destination is read-only. Include the directory in scuro-helper.service ReadWritePaths")
	}
	sample := s.cfg.Fit
	if sample == nil {
		sample = fit.Current
	}
	// Vault disks are preallocated, so a move needs the full size. The copy
	// skips zero-filled chunks but reserves every block before selection.
	need := fit.Need{Who: "Vault " + q.Name, Disks: []fit.Disk{{Dir: q.Parent, Bytes: uint64(q.MiB) << 20, What: "the vault disk"}}}
	if problems := sample().Check(need); len(problems) > 0 {
		return "", errors.New(strings.Join(problems, ". "))
	}
	summary := fmt.Sprintf("%s (%d MiB) at %s", q.Name, q.MiB, dest)
	if q.DryRun {
		return summary, nil
	}
	if err := os.MkdirAll(base, 0755); err != nil {
		return "", err
	}
	// Never stage under a prefix swept on startup. After an exchange this
	// directory can contain the original vault until the parent is synced.
	if q.Parent != base {
		if err := checkVaultMountRoot(q.Parent, q.Mount); err != nil {
			return "", err
		}
	}
	stage, err := os.MkdirTemp(q.Parent, ".vault-move-")
	if err != nil {
		return "", fmt.Errorf("vault: ensure the storage is mounted and permitted in scuro-helper.service ReadWritePaths: %w", err)
	}
	defer func() {
		if stage != "" {
			os.RemoveAll(stage)
		}
	}()
	target := filepath.Join(stage, q.Name)
	var id string
	if q.Create {
		v := &vaultPlan{dir: target, sealed: true}
		var cleanup []func() error
		if err := createVault(stage, v, q.Owner, os.Geteuid(), q.MiB, &cleanup); err != nil {
			return "", err
		}
		id = v.id
	} else {
		if err := copyStoppedVault(src, target, meta, s.cfg.requireRoot()); err != nil {
			return "", err
		}
		id = meta.ID
	}
	if err := syncVaultDir(stage); err != nil {
		return "", err
	}
	if err := syncVaultDir(q.Parent); err != nil {
		return "", err
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if err := helperipc.HostChange(); err != nil {
		return "", fmt.Errorf("vault: %w", err)
	}
	// External data is durable before the single atomic selection change.
	// If interrupted, an unselected copy can remain but cannot take over.
	oldPath := src
	if dest != entry {
		loc, err := os.MkdirTemp(base, ".vault-location-")
		if err != nil {
			return "", err
		}
		defer func() {
			if loc != "" {
				os.RemoveAll(loc)
			}
		}()
		link := filepath.Join(loc, "location")
		data, err := json.Marshal(vaultLocation{Parent: q.Parent, Mount: q.Mount, ID: id})
		if err != nil {
			return "", err
		}
		if err := writeVaultFile(link, data); err != nil {
			return "", err
		}
		if err := syncVaultDir(loc); err != nil {
			return "", err
		}
		if err := syncVaultDir(base); err != nil {
			return "", err
		}
		if err := atomicdir.RenameNoReplace(target, dest); err != nil {
			return "", err
		}
		if err := syncVaultDir(q.Parent); err != nil {
			return "", fmt.Errorf("vault: the vault did not move. Check the incomplete copy in %s: %w", dest, err)
		}
		if q.Create {
			err = atomicdir.RenameNoReplace(link, entry)
		} else {
			err = atomicdir.Exchange(link, entry)
		}
		if err != nil {
			return "", fmt.Errorf("vault: the vault did not move. Check the incomplete copy in %s: %w", dest, err)
		}
		if src == entry {
			oldPath = link
		}
		if err := errors.Join(syncVaultDir(base), syncVaultDir(loc)); err != nil {
			retained := loc
			loc = ""
			return "", fmt.Errorf("vault: the vault moved to %s, but this is possibly not saved on the disk. Keep %s and %s: %w", dest, retained, oldPath, err)
		}
	} else {
		if err := atomicdir.Exchange(target, entry); err != nil {
			return "", err
		}
		if err := errors.Join(syncVaultDir(base), syncVaultDir(stage)); err != nil {
			stage = ""
			return "", fmt.Errorf("vault: cannot confirm that the move is saved on the disk. Keep %s and %s: %w", src, entry, err)
		}
	}
	if !q.Create {
		if err := os.RemoveAll(oldPath); err != nil {
			return "", fmt.Errorf("vault: the vault moved to %s, but the old files are still in %s: %w", dest, oldPath, err)
		}
		if err := syncVaultDir(filepath.Dir(oldPath)); err != nil {
			return "", fmt.Errorf("vault: the vault moved to %s, but the removal of the old files is possibly not saved on the disk: %w", dest, err)
		}
	}
	s.log.Info("vault location selected", "name", q.Name, "path", dest, "created", q.Create)
	return summary, nil
}

// Detect bind mounts even on the same device. A mounted source cannot
// be exchanged, and cleaning one up could affect another location.
func checkVaultMount(src string) error {
	mountID := func(path string) (string, error) {
		f, err := os.Open(path)
		if err != nil {
			return "", err
		}
		defer f.Close()
		data, err := os.ReadFile(fmt.Sprintf("/proc/self/fdinfo/%d", f.Fd()))
		if err != nil {
			return "", err
		}
		for line := range strings.SplitSeq(string(data), "\n") {
			if id, ok := strings.CutPrefix(line, "mnt_id:"); ok {
				return strings.TrimSpace(id), nil
			}
		}
		return "", errors.New("vault: cannot confirm which filesystem is mounted")
	}
	parent, err := mountID(filepath.Dir(src))
	if err != nil {
		return err
	}
	for _, path := range []string{src, filepath.Join(src, "tpm"), filepath.Join(src, "vault.raw"), filepath.Join(src, "vault.json")} {
		if err := checkOwned(path, path == src || path == filepath.Join(src, "tpm"), false); err != nil {
			return err
		}
		id, err := mountID(path)
		if err != nil {
			return err
		}
		if id != parent {
			return fmt.Errorf("vault: %s is separately mounted. Keep the mount in place and migrate from a backup", path)
		}
	}
	return nil
}

func copyStoppedVault(src, dest string, m *vaultMeta, root bool) error {
	if err := checkOwned(src, true, root); err != nil {
		return err
	}
	files, err := os.ReadDir(src)
	if err != nil {
		return err
	}
	if len(files) != 3 {
		return errors.New("vault: the directory of the vault has missing or unknown files. Keep it and check it")
	}
	tpm := filepath.Join(src, "tpm")
	if err := checkOwned(tpm, true, root); err != nil {
		return err
	}
	state, err := readVaultState(tpm)
	if err != nil {
		return err
	}
	defer vaultbackup.ClearState(state)
	raw := filepath.Join(src, "vault.raw")
	if err := checkOwned(raw, false, root); err != nil {
		return err
	}
	empty, err := sealedVaultEmpty(raw)
	if err != nil {
		return err
	}
	if !empty && len(state) == 0 {
		return errors.New("vault: missing TPM state")
	}
	if err := os.Mkdir(dest, 0711); err != nil {
		return err
	}
	if err := os.Mkdir(filepath.Join(dest, "tpm"), 0700); err != nil {
		return err
	}
	for _, file := range state {
		if err := checkOwned(filepath.Join(tpm, file.Name), false, root); err != nil {
			return err
		}
		if err := writeChecked(filepath.Join(dest, "tpm", file.Name), file.Data); err != nil {
			return err
		}
	}
	if err := syncVaultDir(filepath.Join(dest, "tpm")); err != nil {
		return err
	}
	record, err := readOwned(filepath.Join(src, "vault.json"), vaultbackup.MaxManifest, root)
	if err != nil {
		return err
	}
	if err := writeChecked(filepath.Join(dest, "vault.json"), record); err != nil {
		return err
	}
	in, err := os.Open(raw)
	if err != nil {
		return err
	}
	defer in.Close()
	size := int64(m.MiB) << 20
	if st, err := in.Stat(); err != nil || st.Size() != size {
		return errors.New("vault: disk size changed")
	}
	path := filepath.Join(dest, "vault.raw")
	out, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	sum := sha256.New()
	_, err = io.CopyN(io.MultiWriter(&vaultSparseWriter{f: out}, sum), in, size)
	if err == nil {
		// Trailing holes do not extend the file.
		err = out.Truncate(size)
	}
	if err == nil {
		// Skipped zeros become reserved blocks without writing them, as
		// at creation: a full disk fails here, not in the guest later.
		if ferr := syscall.Fallocate(int(out.Fd()), 0, 0, size); ferr != nil && !errors.Is(ferr, syscall.EOPNOTSUPP) {
			err = fmt.Errorf("vault: reserve %d MiB at the destination: %w", m.MiB, ferr)
		}
	}
	if err = errors.Join(err, out.Sync(), out.Close()); err != nil {
		return err
	}
	got, err := digest.File(path)
	if err != nil {
		return err
	}
	if !bytes.Equal(got[:], sum.Sum(nil)) {
		return errors.New("vault: the copy of the disk differs from the original")
	}
	if err := os.Chmod(dest, 0711); err != nil {
		return err
	}
	return syncVaultDir(dest)
}

func writeChecked(path string, data []byte) error {
	if err := writeVaultFile(path, data); err != nil {
		return err
	}
	got, err := digest.File(path)
	if err != nil {
		return err
	}
	if got != sha256.Sum256(data) {
		return errors.New("vault: the copy of the vault record differs from the original")
	}
	return nil
}
