// Package imagework tracks private image work with process-held leases. A name
// or an old timestamp alone never authorizes removal of a directory.
package imagework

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

	"scuro/internal/helperipc"
	"scuro/internal/imagesig"
)

const (
	Stage     = ".install-"
	Pin       = "vm-"
	leaseName = ".lease"
	maxRecord = 8192

	// KeptGroup is the cgroup reference of a kept pin: a path under the cgroup
	// mount that never exists, so no process can be counted as using the pin and
	// only a vault that needs the build keeps it from being reclaimed.
	KeptGroup = "/sys/fs/cgroup/scuro-kept-image"
)

// Record is root-written metadata, not an authentication claim. Unknown or
// damaged records are retained. A committing stage may contain the old image
// after an exchange, or describe a published image whose release floor lagged.
type Record struct {
	Version int    `json:"version"`
	Kind    string `json:"kind"`
	Image   string `json:"image"`
	Digest  string `json:"digest,omitempty"`
	Group   string `json:"group,omitempty"`
	Phase   string `json:"phase"`
	Scope   string `json:"kernel_scope,omitempty"`
}

// diskRecord's checksum detects damaged metadata, not a malicious root writer.
type diskRecord struct {
	Record
	Checksum string `json:"checksum"`
}

func encodeRecord(r Record, name string) ([]byte, error) {
	data, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	return json.Marshal(diskRecord{Record: r, Checksum: fmt.Sprintf("sha256:%x", sha256.Sum256(append(append(data, 0), []byte(name)...)))})
}

// A cgroup path is meaningful only in its creator's kernel and namespace.
// Foreign or previous-boot pins are retained rather than treating a missing
// local cgroup as proof that their remote processes are gone. A kept pin never
// had a process.
func kernelScope() (string, error) {
	f, err := os.Open("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return "", err
	}
	data, err := io.ReadAll(io.LimitReader(f, 65))
	f.Close()
	if err != nil {
		return "", err
	}
	boot := strings.TrimSpace(string(data))
	if len(boot) != 36 {
		return "", errors.New("kernel boot identity is unavailable")
	}
	ns, err := os.Readlink("/proc/self/ns/cgroup")
	if err != nil || !strings.HasPrefix(ns, "cgroup:[") || !strings.HasSuffix(ns, "]") || len(ns) > 64 {
		return "", errors.New("cgroup namespace identity is unavailable")
	}
	return boot + " " + ns, nil
}

func validDigest(s string) bool {
	return len(s) == 71 && strings.HasPrefix(s, "sha256:") && strings.IndexFunc(s[7:], func(c rune) bool { return !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') }) == -1
}

func (r Record) valid() bool {
	if r.Version != 1 || !helperipc.ValidImageName(r.Image) {
		return false
	}
	switch r.Kind {
	case Stage:
		return r.Scope == "" && r.Group == "" && ((r.Phase == "copying" && r.Digest == "") || (r.Phase == "committing" && validDigest(r.Digest)))
	case Pin:
		return r.Scope != "" && len(r.Scope) <= 128 && validDigest(r.Digest) && filepath.IsAbs(r.Group) && filepath.Clean(r.Group) == r.Group && r.Phase == "pinned"
	}
	return false
}

// Dir owns its lease until Close or Remove. No lease descriptor is given to a
// VM; kernel cgroup references are checked separately before reclaiming pins.
type Dir struct {
	Path   string
	Record Record
	file   *os.File
}

func owned(path string, directory, root bool) error {
	s, err := os.Lstat(path)
	if err != nil {
		return err
	}
	uid, ok := s.Sys().(*syscall.Stat_t)
	if !ok || s.IsDir() != directory || (!directory && !s.Mode().IsRegular()) || s.Mode().Perm()&0o022 != 0 || (root && uid.Uid != 0) {
		return fmt.Errorf("unsafe image work path %s", path)
	}
	return nil
}

// Create publishes no usable record until it holds the lock. A crash before
// that leaves an unmarked directory, which recovery preserves as uncertain.
func Create(base string, record Record, root bool) (*Dir, error) {
	if record.Kind == Pin {
		scope, err := kernelScope()
		if err != nil {
			return nil, err
		}
		record.Scope = scope
	}
	if !record.valid() {
		return nil, errors.New("invalid image work record")
	}
	if err := os.MkdirAll(base, 0o755); err != nil {
		return nil, err
	}
	if err := owned(base, true, root); err != nil {
		return nil, err
	}
	if record.Kind == Pin {
		if err := os.Chmod(base, 0o755); err != nil {
			return nil, err
		}
	}
	path, err := os.MkdirTemp(base, record.Kind)
	if err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(path, leaseName), os.O_CREATE|os.O_EXCL|os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		os.RemoveAll(path)
		return nil, err
	}
	d := &Dir{Path: path, Record: record, file: f}
	if err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err == nil {
		err = d.write()
	}
	if err == nil && record.Kind == Pin {
		err = os.Chmod(path, 0o755)
	}
	if err == nil {
		err = syncDir(base)
	}
	if err != nil {
		d.Remove()
		return nil, err
	}
	return d, nil
}

func syncDir(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	return errors.Join(f.Sync(), f.Close())
}

func (d *Dir) write() error {
	data, err := encodeRecord(d.Record, filepath.Base(d.Path))
	if err != nil {
		return err
	}
	if len(data) > maxRecord {
		return errors.New("the record of an image operation is too large")
	}
	// Keep the same inode: replacing the lease file would break flock's
	// identity. A torn write is invalid metadata and is never swept.
	if err := d.file.Truncate(0); err != nil {
		return err
	}
	if _, err := d.file.WriteAt(data, 0); err != nil {
		return err
	}
	if err := d.file.Sync(); err != nil {
		return err
	}
	return syncDir(d.Path)
}

// Committing is durable before the first possible publication rename.
func (d *Dir) Committing(digest string) error {
	if d.Record.Kind != Stage || !validDigest(digest) {
		return errors.New("not a publication stage")
	}
	d.Record.Phase = "committing"
	d.Record.Digest = digest
	return d.write()
}

// Keep turns the pin of a VM into a kept one. The caller has checked that no
// process of the VM is left: from now on only vaults decide about the pin, also
// after a restart of the host. A write that stops in the middle leaves a damaged
// record, and the pin of such a record always stays.
func (d *Dir) Keep() error {
	if d.Record.Kind != Pin {
		return errors.New("not an image pin")
	}
	d.Record.Group = KeptGroup
	return d.write()
}

// IsKept reports whether the pin at path is a kept one that nobody works on.
func IsKept(path string, root bool) bool {
	f, _, record, err := openRecord(path, Pin, root)
	if err != nil {
		return false
	}
	f.Close()
	return record.Group == KeptGroup
}

// KeptImage is the name of the image that the pin at path is a build of, or "" if
// its record cannot be read: only root can, and not while a VM uses the pin.
func KeptImage(path string, root bool) string {
	f, _, record, err := openRecord(path, Pin, root)
	if err != nil {
		return ""
	}
	f.Close()
	return record.Image
}

// SignedBuild finds the build of image with this manifest digest that one of keys
// has signed: the installed image, or a build that the helper keeps. Images with
// different names can have the same manifest, and each has a signature of its own.
// So a build with a wrong signature does not end the search.
func SignedBuild(images, image, digest string, keys []imagesig.PublicKey) (dir string, manifest []byte, err error) {
	if !helperipc.ValidImageName(image) {
		return "", nil, fmt.Errorf("invalid image name %q", image)
	}
	kept, err := filepath.Glob(filepath.Join(images, ".pins", Pin+"*"))
	if err != nil {
		return "", nil, err
	}
	why := errors.New("that build is not on this host")
	for _, dir := range append([]string{filepath.Join(images, image)}, kept...) {
		data, err := readSmall(filepath.Join(dir, "manifest.json"), 64<<10)
		if err != nil || fmt.Sprintf("sha256:%x", sha256.Sum256(data)) != digest {
			continue
		}
		sig, err := readSmall(filepath.Join(dir, "manifest.sig"), imagesig.MaxSignatureFile)
		if err == nil {
			_, err = imagesig.Verify(keys, image, data, sig)
		}
		if err == nil {
			return dir, data, nil
		}
		why = err
	}
	return "", nil, why
}

func readSmall(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err == nil && int64(len(data)) > limit {
		err = fmt.Errorf("%s is too large", path)
	}
	return data, err
}

// Sync makes completed hard links durable before a VM can use them.
func (d *Dir) Sync() error { return syncDir(d.Path) }

func (d *Dir) Close() error {
	if d.file == nil {
		return nil
	}
	err := d.file.Close()
	d.file = nil
	return err
}

func (d *Dir) Remove() error { return errors.Join(os.RemoveAll(d.Path), d.Close()) }

// Result describes private work and, for explicit reconciliation, its outcome.
type Result struct {
	Path   string `json:"path"`
	State  string `json:"state"` // removed, active, retained, reconciled
	Reason string `json:"reason,omitempty"`
}

// Recover uses nonblocking locks: a live copier or pin owner is left alone.
// keep must account for non-process references (vaults) and surviving VM cgroups.
// It is called with the candidate's lease held, immediately before removal.
func Recover(base, kind, image string, root bool, keep func(Record) string) ([]Result, error) {
	return walk(base, kind, image, root, keep, nil)
}

// Reconcile visits only recognized committing stages for one image, with their
// leases held and contents checked. It never deletes work. The callback must
// take the image publication lock before checking or changing release history.
func Reconcile(base, image string, root bool, resolve func(string, Record) (string, error)) ([]Result, error) {
	if !helperipc.ValidImageName(image) || resolve == nil {
		return nil, errors.New("an interrupted update needs the name of one image")
	}
	return walk(base, Stage, image, root, nil, resolve)
}

func walk(base, kind, image string, root bool, keep func(Record) string, resolve func(string, Record) (string, error)) ([]Result, error) {
	if kind != Stage && kind != Pin {
		return nil, errors.New("invalid image work kind")
	}
	if err := owned(base, true, root); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	parent, err := os.Open(base)
	if err != nil {
		return nil, err
	}
	defer parent.Close()
	var results []Result
	for total := 0; ; {
		entries, err := parent.ReadDir(64)
		if err != nil && err != io.EOF {
			return results, err
		}
		for _, entry := range entries {
			total++
			if total > 4096 {
				return results, errors.New("too many directories of image operations. The others were not checked")
			}
			if !strings.HasPrefix(entry.Name(), kind) {
				continue
			}
			if len(results) >= 32 {
				return results, errors.New("too many results for one run. The other directories were not checked. Run the command again")
			}
			path := filepath.Join(base, entry.Name())
			r := recoverOne(path, kind, image, root, keep, resolve)
			if r.State != "other" {
				if reason := []rune(r.Reason); len(reason) > 256 {
					r.Reason = string(reason[:256]) + "…"
				}
				results = append(results, r)
			}
		}
		if err == io.EOF {
			return results, nil
		}
	}
}

// Only the bounded files our producers create are disposable. Unexpected
// content or a manifest inconsistent with the record requires inspection.
func safeContents(path string, record Record, root bool) error {
	allowed := map[string]bool{leaseName: true}
	if record.Kind == Stage {
		allowed[record.Image] = true
	} else {
		manifest := filepath.Join(path, "manifest.json")
		if err := owned(manifest, false, root); err == nil {
			f, err := os.OpenFile(manifest, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
			if err != nil {
				return err
			}
			data, err := io.ReadAll(io.LimitReader(f, 65537))
			f.Close()
			if err != nil || len(data) > 65536 || fmt.Sprintf("sha256:%x", sha256.Sum256(data)) != record.Digest {
				return errors.New("pin manifest is damaged or does not match its record")
			}
			var names struct {
				Kernel string `json:"kernel"`
				Root   string `json:"root"`
			}
			if err := json.Unmarshal(data, &names); err != nil || !helperipc.ValidImageName(names.Kernel) || !helperipc.ValidImageName(names.Root) {
				return errors.New("pin manifest file names are unknown")
			}
			for _, n := range []string{"manifest.json", "manifest.sig", names.Kernel, names.Root} {
				allowed[n] = true
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	entries, err := f.ReadDir(8)
	if err != nil && err != io.EOF {
		return err
	}
	if len(entries) >= 8 {
		return errors.New("unexpected image work contents")
	}
	for _, entry := range entries {
		if !allowed[entry.Name()] {
			return errors.New("the directory holds unknown files, so it was not removed")
		}
		directory := record.Kind == Stage && entry.Name() == record.Image
		child := filepath.Join(path, entry.Name())
		if err := owned(child, directory, root); err != nil {
			return err
		}
		if directory {
			df, err := os.Open(child)
			if err != nil {
				return err
			}
			files, err := df.ReadDir(5)
			df.Close()
			if err != nil && err != io.EOF {
				return err
			}
			if len(files) > 4 {
				return errors.New("unexpected publication contents")
			}
			for _, file := range files {
				switch file.Name() {
				case "manifest.json", "manifest.sig", "vmlinuz", "root.raw":
				default:
					return errors.New("unrecognized publication contents")
				}
				if err := owned(filepath.Join(child, file.Name()), false, root); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

var errActive = errors.New("image work is in use")

// openRecord takes the lease of the work directory at path without waiting and
// reads its record. Close the file to give the lease back.
func openRecord(path, kind string, root bool) (*os.File, os.FileInfo, Record, error) {
	lease := filepath.Join(path, leaseName)
	if err := owned(lease, false, root); err != nil {
		return nil, nil, Record{}, fmt.Errorf("unrecognized work directory: %w", err)
	}
	f, err := os.OpenFile(lease, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, Record{}, err
	}
	info, record, err := readRecord(f, path, kind)
	if err != nil {
		f.Close()
		return nil, nil, Record{}, err
	}
	return f, info, record, nil
}

func readRecord(f *os.File, path, kind string) (info os.FileInfo, record Record, err error) {
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err == syscall.EWOULDBLOCK {
		return nil, record, errActive
	} else if err != nil {
		return nil, record, err
	}
	if info, err = f.Stat(); err != nil {
		return nil, record, err
	}
	if !info.Mode().IsRegular() || info.Size() > maxRecord {
		return nil, record, errors.New("invalid image work lease")
	}
	data, err := io.ReadAll(io.LimitReader(f, maxRecord+1))
	if err != nil {
		return nil, record, err
	}
	if len(data) > maxRecord {
		return nil, record, errors.New("oversized image work record")
	}
	var stored diskRecord
	if err := json.Unmarshal(data, &stored); err != nil {
		return nil, record, errors.New("unreadable image work record")
	}
	canonical, _ := encodeRecord(stored.Record, filepath.Base(path))
	if !stored.Record.valid() || stored.Record.Kind != kind || !bytes.Equal(data, canonical) {
		return nil, record, errors.New("unknown or damaged image work record")
	}
	return info, stored.Record, nil
}

func recoverOne(path, kind, image string, root bool, keep func(Record) string, resolve func(string, Record) (string, error)) Result {
	retained := func(err error) Result { return Result{Path: path, State: "retained", Reason: err.Error()} }
	if err := owned(path, true, root); err != nil {
		return retained(err)
	}
	dirInfo, err := os.Lstat(path)
	if err != nil {
		return retained(err)
	}
	f, info, record, err := openRecord(path, kind, root)
	if errors.Is(err, errActive) {
		return Result{Path: path, State: "active"}
	}
	if err != nil {
		return retained(err)
	}
	defer f.Close()
	lease := filepath.Join(path, leaseName)
	if image != "" && record.Image != image {
		return Result{Path: path, State: "other"}
	}
	if resolve != nil && record.Phase != "committing" {
		return Result{Path: path, State: "other"}
	}
	if resolve == nil && record.Kind == Stage && record.Phase == "committing" {
		return retained(errors.New("the interrupted update has possibly installed this image. Run sudo scuro image reconcile for it"))
	}
	if record.Kind == Pin && record.Group != KeptGroup {
		scope, err := kernelScope()
		if err != nil || scope != record.Scope {
			return retained(errors.New("a VM from before the last reboot used it, and Scuro cannot check if processes of that VM are left"))
		}
	}
	if err := safeContents(path, record, root); err != nil {
		return retained(err)
	}
	if keep != nil {
		if why := keep(record); why != "" {
			return Result{Path: path, State: "retained", Reason: why}
		}
	} else if kind == Pin {
		return retained(errors.New("Scuro did not check if a VM or a vault still needs it"))
	}
	// Another recovery could have opened the same lease before it was removed.
	// Never remove a replacement directory or a different lease inode.
	now, err := os.Lstat(path)
	if err != nil || !os.SameFile(dirInfo, now) {
		return retained(errors.New("the directory changed during the check"))
	}
	now, err = os.Lstat(lease)
	if err != nil || !os.SameFile(info, now) {
		return retained(errors.New("the lock of the directory changed during the check"))
	}
	if resolve != nil {
		reason, err := resolve(path, record)
		if err != nil {
			return retained(err)
		}
		return Result{Path: path, State: "reconciled", Reason: reason}
	}
	if err := os.RemoveAll(path); err != nil {
		return retained(err)
	}
	return Result{Path: path, State: "removed"}
}
