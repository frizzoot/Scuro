package helper

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"scuro/internal/atomicdir"
	"scuro/internal/fit"
	"scuro/internal/helperipc"
	"scuro/internal/imagepublish"
	"scuro/internal/policy"
	"scuro/internal/proto"
	"scuro/internal/vaultbackup"
)

func (s *Server) claimVaultOperation(name string, owner int, restore bool) (func(), error) {
	if !policy.ValidName(name) || owner < 0 {
		return nil, errors.New("vault: invalid vault name or owner")
	}
	if restore && owner == 0 {
		if err := s.checkVaultOnline(name); err != nil {
			return nil, err
		}
	}
	s.imageWorkMu.Lock()
	defer s.imageWorkMu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	// A caller other than root is authorized before anything else about the
	// vault is told: whether its VM runs, its cgroup, a busy vault or the
	// host's limit. Root is told those first, as before.
	var meta *vaultMeta
	lookup := func() (err error) {
		meta, err = s.lookupVaultLocked(name, owner)
		return err
	}
	if owner != 0 && (!restore || !s.vaultNameFreeLocked(name, owner)) {
		if err := lookup(); err != nil {
			return nil, err
		}
	}
	if _, running := s.vms[name]; running {
		return nil, errors.New("vault: stop the VM before working on its vault")
	}
	// QEMU exiting is not sufficient if its cgroup still contains swtpm or
	// another descendant. Never snapshot TPM state that may still be changing.
	cg := filepath.Join(s.cgParent, "vm-"+name)
	if _, err := os.Lstat(cg); err == nil {
		events, err := os.ReadFile(filepath.Join(cg, "cgroup.events"))
		if err != nil || !strings.Contains("\n"+string(events), "\npopulated 0\n") {
			return nil, errors.New("vault: the VM cgroup may still contain processes. Finish stopping it before backup or restore")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, errors.New("vault: cannot confirm that the VM cgroup is stopped")
	}
	if s.vaultBusy[name] {
		return nil, errors.New("vault: an operation is already in progress for this vault")
	}
	if len(s.vaultBusy) >= 2 {
		return nil, errors.New("vault: two vault operations are already in progress. Try again when one finishes")
	}
	if restore {
		if _, err := os.Lstat(filepath.Join(s.cfg.VaultDir, name)); !errors.Is(err, os.ErrNotExist) {
			return nil, errors.New("vault: the restore destination already exists or cannot be checked. Existing data will not be overwritten")
		}
	} else {
		if meta == nil {
			if err := lookup(); err != nil {
				return nil, err
			}
		}
		if !meta.Sealed {
			return nil, errors.New("vault: only an encrypted vault can have a backup")
		}
		if meta.Pending != nil && meta.Pending.Ready {
			return nil, errors.New("vault: an upgrade of this vault is not finished. Start the VM once, then make the backup")
		}
	}
	if s.vaultBusy == nil {
		s.vaultBusy = map[string]bool{}
	}
	s.vaultBusy[name] = true
	if restore {
		if s.vaultRestorer == nil {
			s.vaultRestorer = map[string]int{}
		}
		s.vaultRestorer[name] = owner
	}
	return func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		delete(s.vaultBusy, name)
		delete(s.vaultRestorer, name)
	}, nil
}

// vaultNameFreeLocked reports whether no vault called name exists, so that
// owner may be told the state of a restore to it. A name is not free while
// another account restores to it, or if its storage is offline or cannot be
// checked. The caller holds s.mu.
func (s *Server) vaultNameFreeLocked(name string, owner int) bool {
	if s.checkVaultOnline(name) != nil {
		return false
	}
	if by, ok := s.vaultRestorer[name]; s.vaultBusy[name] && (!ok || by != owner) {
		return false
	}
	_, err := os.Lstat(filepath.Join(s.cfg.VaultDir, name))
	return errors.Is(err, os.ErrNotExist)
}

// The daemon relays this stream without choosing filesystem paths. Export
// ends at EOF; a successful, complete archive is required for publication.
// Restore ends with a second Response after the caller half-closes its upload.
func (s *Server) serveVault(conn net.Conn, req helperipc.Request) {
	defer clear(req.BackupIdentity)
	c := helperipc.NewVaultConn(conn)
	reply := func(err error) error {
		resp := helperipc.Response{}
		if err != nil {
			resp.Error = err.Error()
		}
		return proto.WriteMax(c, helperipc.TypeResponse, resp, helperipc.MaxFrame)
	}
	if err := helperipc.ValidateVaultRequest(req); err != nil {
		reply(err)
		return
	}
	restore := req.Op == helperipc.OpVaultRestore
	release, err := s.claimVaultOperation(req.Name, req.Owner, restore)
	if err != nil {
		reply(err)
		return
	}
	defer release()
	opened := helperipc.Response{}
	var source *vaultMeta
	if !restore {
		// Nothing can change this record until release. The caller gets its ID
		// and boot, and the archive is made from it.
		source, err = readVaultMeta(s.vaultDir(req.Name))
		if err == nil && req.ExpectedVaultID != "" && source.ID != req.ExpectedVaultID {
			err = errors.New("vault: this vault is different from the one selected for the backup")
		}
		if err != nil {
			reply(err)
			return
		}
		s.mu.Lock()
		v := s.vaultInfoLocked(req.Name, source)
		s.mu.Unlock()
		v.Busy = false
		opened.Vaults = []helperipc.VaultInfo{v}
	}
	if err := proto.WriteMax(c, helperipc.TypeResponse, opened, helperipc.MaxFrame); err != nil {
		return
	}
	if restore {
		err = s.restoreVault(c, req.Name, req.Owner, req.BackupIdentity)
		var meta *vaultMeta
		if err == nil {
			meta, err = readVaultMeta(s.vaultDir(req.Name))
		}
		if err != nil {
			reply(err)
		} else {
			s.mu.Lock()
			v := s.vaultInfoLocked(req.Name, meta)
			s.mu.Unlock()
			v.Busy = false
			err = proto.WriteMax(c, helperipc.TypeResponse, helperipc.Response{Vaults: []helperipc.VaultInfo{v}}, helperipc.MaxFrame)
		}
	} else {
		err = s.backupVault(c, req.Name, source, req.BackupRecipient)
	}
	if err != nil {
		s.log.Warn("vault operation failed", "op", req.Op, "name", req.Name, "by_uid", req.Owner, "err", err)
	} else {
		s.log.Info("vault operation completed", "op", req.Op, "name", req.Name, "by_uid", req.Owner)
	}
}

func (s *Server) backupVault(w io.Writer, name string, meta *vaultMeta, recipient string) error {
	dir := s.vaultDir(name)
	if s.cfg.requireRoot() {
		for _, p := range []struct {
			path string
			dir  bool
		}{{dir, true}, {filepath.Join(dir, "vault.raw"), false}, {filepath.Join(dir, "vault.json"), false}, {filepath.Join(dir, "tpm"), true}} {
			if err := checkOwned(p.path, p.dir, true); err != nil {
				return fmt.Errorf("vault: a backup needs a stopped VM and vault files that only root can read: %w", err)
			}
		}
	}
	disk, err := os.OpenFile(filepath.Join(dir, "vault.raw"), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer disk.Close()
	st, err := disk.Stat()
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() || st.Size() != int64(meta.MiB)<<20 {
		return errors.New("vault: disk size or type has changed")
	}
	files, err := readVaultState(filepath.Join(dir, "tpm"))
	if err != nil {
		return err
	}
	defer vaultbackup.ClearState(files)
	if s.cfg.requireRoot() {
		for _, f := range files {
			if err := checkOwned(filepath.Join(dir, "tpm", f.Name), false, true); err != nil {
				return err
			}
		}
	}
	_, err = vaultbackup.Write(w, disk, vaultbackup.Manifest{Version: vaultbackup.Version, Name: name, MiB: meta.MiB, Boot: meta.Boot}, files, recipient)
	return err
}

func readVaultState(dir string) ([]vaultbackup.StateFile, error) {
	st, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if !st.IsDir() {
		return nil, errors.New("vault: TPM state is not a real directory")
	}
	d, err := os.Open(dir)
	if err != nil {
		return nil, err
	}
	defer d.Close()
	entries, err := d.ReadDir(vaultbackup.MaxFiles + 2)
	if err != nil && err != io.EOF {
		return nil, err
	}
	var files []vaultbackup.StateFile
	ok := false
	defer func() {
		if !ok {
			vaultbackup.ClearState(files)
		}
	}()
	total := 0
	for _, e := range entries {
		if e.Name() == ".lock" {
			continue
		} // swtpm's process lock is not persistent state
		f, err := os.OpenFile(filepath.Join(dir, e.Name()), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if err != nil {
			return nil, errors.New("vault: cannot read a TPM state file")
		}
		st, err := f.Stat()
		if err != nil || !st.Mode().IsRegular() || st.Size() > vaultbackup.MaxState {
			f.Close()
			return nil, errors.New("vault: unexpected TPM state file type or size")
		}
		data, err := io.ReadAll(io.LimitReader(f, int64(vaultbackup.MaxState-total)+1))
		f.Close()
		if err != nil {
			clear(data)
			return nil, err
		}
		total += len(data)
		files = append(files, vaultbackup.StateFile{Name: e.Name(), Data: data})
		if total > vaultbackup.MaxState || len(files) > vaultbackup.MaxFiles {
			return nil, errors.New("vault: TPM state exceeds the backup limit")
		}
	}
	ok = true
	return files, nil
}

// vaultStagingPrefix names the private directory a restore is assembled in
// before it is published under the vault's name.
const vaultStagingPrefix = ".restore-"

// sweepVaultStaging removes unpublished initialization or restore staging left by a helper that was killed
// or lost power mid-restore. Nothing was published from it, no vault has such
// a name, and no restore can be running while the helper starts.
func sweepVaultStaging(vaultDir string, log *slog.Logger) {
	if vaultDir == "" {
		return
	}
	ents, err := os.ReadDir(vaultDir)
	if err != nil {
		return
	}
	for _, e := range ents {
		if !e.IsDir() || (!strings.HasPrefix(e.Name(), vaultStagingPrefix) && !strings.HasPrefix(e.Name(), vaultInitPrefix)) {
			continue
		}
		if err := os.RemoveAll(filepath.Join(vaultDir, e.Name())); err != nil {
			log.Warn("could not remove the files of an interrupted vault restore", "dir", e.Name(), "err", err)
			continue
		}
		log.Info("removed the files of an interrupted vault restore", "dir", e.Name())
	}
}

func (s *Server) restoreVault(r io.Reader, name string, owner int, identity []byte) error {
	if err := os.MkdirAll(s.cfg.VaultDir, 0755); err != nil {
		return err
	}
	dir, err := os.MkdirTemp(s.cfg.VaultDir, vaultStagingPrefix)
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	disk, err := os.OpenFile(filepath.Join(dir, "vault.raw"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	m, files, err := vaultbackup.Read(r, &restoredDisk{vaultSparseWriter{f: disk}, s.vaultFits(name)}, identity)
	defer vaultbackup.ClearState(files)
	if err == nil && m.Name != name {
		err = errors.New("vault: restore must use the backup's original vault name")
	}
	if err == nil {
		err = m.CheckHost()
	}
	if err == nil {
		err = disk.Truncate(int64(m.MiB) << 20)
	}
	if err == nil {
		err = disk.Sync()
	}
	if cerr := disk.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	tpm := filepath.Join(dir, "tpm")
	if err := os.Mkdir(tpm, 0700); err != nil {
		return err
	}
	for _, f := range files {
		if err := writeVaultFile(filepath.Join(tpm, f.Name), f.Data); err != nil {
			return err
		}
	}
	if err := syncVaultDir(tpm); err != nil {
		return err
	}
	meta, err := json.Marshal(vaultMeta{Version: 1, ID: rand.Text(), Owner: owner, MiB: m.MiB, Sealed: true, Boot: m.Boot})
	if err != nil {
		return err
	}
	if err := writeVaultFile(filepath.Join(dir, "vault.json"), meta); err != nil {
		return err
	}
	if err := os.Chmod(dir, 0711); err != nil {
		return err
	}
	if err := syncVaultDir(dir); err != nil {
		return err
	}
	// Whoever replaces or removes an image build asks first which vaults need
	// it. This lock keeps that question and the new vault apart.
	if s.cfg.ImagesDir != "" && m.Boot != nil && helperipc.ValidImageName(m.Boot.Image) {
		lock, err := imagepublish.Lock(s.cfg.ImagesDir, m.Boot.Image, false, s.cfg.requireRoot())
		if err != nil {
			return err
		}
		defer lock.Close()
	}
	if err := atomicdir.RenameNoReplace(dir, filepath.Join(s.cfg.VaultDir, name)); err != nil {
		return fmt.Errorf("vault: the vault was not restored. Existing data did not change: %w", err)
	}
	if err := syncVaultDir(s.cfg.VaultDir); err != nil {
		return fmt.Errorf("vault: the vault is restored, but this is possibly not saved on the disk. Check the vault before the next try: %w", err)
	}
	return nil
}

func writeVaultFile(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}
func syncVaultDir(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

// vaultFits checks the free space in the vault directory for a vault disk.
func (s *Server) vaultFits(name string) func(size int64) error {
	sample := s.cfg.Fit
	if sample == nil {
		sample = fit.Current
	}
	return func(size int64) error {
		need := fit.Need{Who: "Vault " + name, Disks: []fit.Disk{{Dir: s.cfg.VaultDir, Bytes: uint64(size), What: "the vault disk"}}}
		if problems := sample().Check(need); len(problems) > 0 {
			return errors.New(strings.Join(problems, ". "))
		}
		return nil
	}
}

// restoredDisk takes its full size on the host before the backup's disk is
// read, as a new vault does.
type restoredDisk struct {
	vaultSparseWriter
	fits func(size int64) error
}

func (d *restoredDisk) Reserve(size int64) error {
	if err := d.fits(size); err != nil {
		return err
	}
	return reserveSpace(d.f, size)
}

type vaultSparseWriter struct{ f *os.File }

func (w *vaultSparseWriter) Write(p []byte) (int, error) {
	if bytes.Count(p, []byte{0}) == len(p) {
		_, err := w.f.Seek(int64(len(p)), io.SeekCurrent)
		if err != nil {
			return 0, err
		}
		return len(p), nil
	}
	return w.f.Write(p)
}
