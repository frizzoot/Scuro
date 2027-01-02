package roottar

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"slices"
	"strings"

	"unicode"
	"unicode/utf8"

	"scuro/internal/packageinventory"
	"scuro/internal/translation"
)

const (
	agentPath    = "usr/lib/scuro/agent"
	workloadPath = "etc/scuro/workload.json"
	statusPath   = "var/lib/dpkg/status"
)

type entry struct {
	kind     byte
	mode     int64
	uid, gid int
	link     string
	data     *io.SectionReader
}

type tree struct {
	lim       Limits
	files     map[string]*entry
	data      *os.File
	offset    int64
	inventory []byte
}

// Permit the leading ./ and directory slash written by tar -C root ... .
// Do not clean up ambiguous paths or interpret a link as a directory.
func nameOf(s string, dir bool, limit int) (string, error) {
	if len(s) > limit || !utf8.ValidString(s) || strings.IndexFunc(s, unicode.IsControl) >= 0 {
		return "", errors.New("invalid root entry name")
	}
	if dir && s == "./" {
		return ".", nil
	}
	s = strings.TrimPrefix(s, "./")
	if dir {
		s = strings.TrimSuffix(s, "/")
		if s == "" {
			return "", errors.New("empty root directory name")
		}
	}
	if !fs.ValidPath(s) || s == "." && !dir {
		return "", errors.New("invalid root path")
	}
	for part := range strings.SplitSeq(s, "/") {
		if len(part) > 255 {
			return "", errors.New("root component too long")
		}
	}
	return s, nil
}

// Guest symlinks are stored as data inside the EROFS image and are never
// followed on the host. Standard Debian trees contain many absolute symlinks
// (such as /var/run -> /run, /etc/alternatives/*, and /etc/ssl/certs/*), so
// both absolute and relative targets are allowed as long as they are non-empty,
// valid UTF-8, and free of control characters (including NUL). No archive entry
// may have a symlink as a parent (enforced in finish).
func validSymlink(target string) bool {
	return target != "" && utf8.ValidString(target) && strings.IndexFunc(target, unicode.IsControl) < 0
}

func (t *tree) add(h *tar.Header, r io.Reader) error {
	name, err := nameOf(h.Name, h.Typeflag == tar.TypeDir, t.lim.MaxNameLen)
	if err != nil {
		return err
	}
	if len(h.Linkname) > t.lim.MaxLinkLen || len(name)+len(h.Linkname) > t.lim.MaxMetadataBytes {
		return errors.New("root name or link budget exceeded")
	}
	t.lim.MaxMetadataBytes -= len(name) + len(h.Linkname)
	if name == agentPath || name == workloadPath || name == packageinventory.Path || name == translation.Path {
		return fmt.Errorf("reserved file %q", name)
	}
	if _, ok := t.files[name]; ok {
		return fmt.Errorf("duplicate root entry %q", name)
	}
	if uint64(h.Uid) >= 0xffffffff || uint64(h.Gid) >= 0xffffffff || h.Mode < 0 || h.Mode&0o6000 != 0 {
		return fmt.Errorf("invalid owner or privileged mode on %q", name)
	}
	for k := range h.PAXRecords {
		if strings.HasPrefix(k, "GNU.sparse.") || k == "SCHILY.realsize" {
			return errors.New("sparse root entry")
		}
	}
	if h.Size < 0 || h.Size > t.lim.MaxExpandedBytes-t.offset || h.Typeflag != tar.TypeReg && h.Size != 0 {
		return fmt.Errorf("invalid size for %q", name)
	}
	e := &entry{kind: h.Typeflag, mode: h.Mode & 0o1777, uid: h.Uid, gid: h.Gid}
	switch h.Typeflag {
	case tar.TypeReg:
		if name == statusPath && h.Size > 64<<20 {
			return errors.New("dpkg status too large")
		}
		e.data = io.NewSectionReader(t.data, t.offset, h.Size)
		if _, err := io.CopyN(t.data, r, h.Size); err != nil {
			return fmt.Errorf("reading %q: %w", name, err)
		}
		t.offset += h.Size
	case tar.TypeDir:
	case tar.TypeSymlink:
		if !validSymlink(h.Linkname) {
			return fmt.Errorf("unsafe symlink %q", name)
		}
		e.link = strings.Clone(h.Linkname)
	case tar.TypeLink:
		target, err := nameOf(h.Linkname, false, t.lim.MaxNameLen)
		if err != nil {
			return err
		}
		e.link = strings.Clone(target)
	default:
		return fmt.Errorf("unsupported root entry %q", name)
	}
	t.files[strings.Clone(name)] = e
	return nil
}

func (t *tree) finish(c Controls) error {
	for _, p := range append(MountPoints(), ".", "usr", "usr/lib", "usr/lib/scuro", "etc", "etc/scuro") {
		d := t.files[p]
		if d == nil {
			d = &entry{kind: tar.TypeDir, mode: 0o755}
			if p == "tmp" {
				d.mode = 0o1777
			}
			t.files[p] = d
		}
		if d.kind != tar.TypeDir {
			return fmt.Errorf("expected directory %q", p)
		}
		switch p {
		case ".", "etc", "usr", "usr/lib":
			if d.uid != 0 || d.mode&0o022 != 0 {
				return fmt.Errorf("unsafe control parent %q", p)
			}
		}
	}
	for name, e := range t.files {
		if parent := t.files[path.Dir(name)]; parent == nil || parent.kind != tar.TypeDir {
			return fmt.Errorf("missing or invalid parent of %q", name)
		}
		if e.kind == tar.TypeLink {
			target, err := t.resolveHardlink(name, e)
			if err != nil {
				return err
			}
			e.data = target.data
		}
	}
	if status := t.files[statusPath]; status != nil {
		if status.kind != tar.TypeReg {
			return errors.New("expected a regular dpkg status file")
		}
		inv, err := packageinventory.FromDPKG(io.NewSectionReader(status.data, 0, status.data.Size()))
		if err != nil {
			return err
		}
		if osRel := t.osReleaseFile(); osRel != nil {
			if err := packageinventory.ParseOSRelease(io.NewSectionReader(osRel.data, 0, osRel.data.Size()), inv); err != nil {
				return err
			}
		}
		t.inventory, err = packageinventory.Encode(inv)
		if err != nil {
			return err
		}
		t.inject(packageinventory.Path, t.inventory, 0o644)
		t.prunePackageMetadata()
	}
	if c.Programs != "" {
		if err := t.injectTranslation(c.Programs); err != nil {
			return err
		}
	}
	t.inject(agentPath, c.Agent, 0o755)
	t.inject(workloadPath, c.Workload, 0o644)
	return nil
}

// injectTranslation checks the translator of the export and writes its hash for
// the guest agent.
func (t *tree) injectTranslation(programs string) error {
	name := strings.TrimPrefix(translation.Interpreter, "/")
	e := t.files[name]
	if e == nil || e.data == nil {
		return fmt.Errorf("the export has no translator %s", translation.Interpreter)
	}
	if e.uid != 0 || e.mode&0o022 != 0 || e.mode&0o005 != 0o005 {
		return fmt.Errorf("unsafe owner or mode on the translator %s", translation.Interpreter)
	}
	data, err := translation.Marker(programs, e.data)
	if err != nil {
		return err
	}
	t.inject(translation.Path, data, 0o644)
	return nil
}

func (t *tree) resolveHardlink(name string, e *entry) (*entry, error) {
	seen := map[string]bool{name: true}
	cur := e
	for {
		if seen[cur.link] {
			return nil, fmt.Errorf("hardlink cycle %q", name)
		}
		seen[cur.link] = true
		target := t.files[cur.link]
		if target == nil || target.uid != e.uid || target.gid != e.gid || target.mode != e.mode {
			return nil, fmt.Errorf("invalid hardlink %q", name)
		}
		if target.kind == tar.TypeReg {
			return target, nil
		}
		if target.kind != tar.TypeLink {
			return nil, fmt.Errorf("invalid hardlink %q", name)
		}
		cur = target
	}
}

func (t *tree) osReleaseFile() *entry {
	for _, p := range []string{"usr/lib/os-release", "etc/os-release"} {
		if e := t.files[p]; e != nil && e.data != nil {
			return e
		}
	}
	return nil
}

func (t *tree) prunePackageMetadata() {
	for name := range t.files {
		for _, prefix := range []string{"var/lib/dpkg", "var/lib/apt", "var/cache/apt"} {
			if name == prefix || strings.HasPrefix(name, prefix+"/") {
				delete(t.files, name)
				break
			}
		}
	}
}

func (t *tree) inject(name string, data []byte, mode int64) {
	t.files[name] = &entry{kind: tar.TypeReg, mode: mode, data: io.NewSectionReader(bytes.NewReader(data), 0, int64(len(data)))}
}

func (t *tree) sortedNames() []string {
	// Sort by path component, as filepath.WalkDir does for the OCI tree.
	names := make([]string, 1, len(t.files))
	names[0] = "."
	for name := range t.files {
		if name != "." {
			names = append(names, strings.ReplaceAll(name, "/", "\x00"))
		}
	}
	slices.Sort(names[1:])
	return names
}

type discardCounter int64

func (d *discardCounter) Write(p []byte) (int, error) {
	*d += discardCounter(len(p))
	return len(p), nil
}

// checkOutputSize computes the exact PAX tar byte size without reading file
// payloads back from disk.
func (t *tree) checkOutputSize(ctx context.Context, names []string, maxOutput int64) error {
	first := make(map[*io.SectionReader]string)
	var total int64
	for _, key := range names {
		if err := ctx.Err(); err != nil {
			return err
		}
		name := strings.ReplaceAll(key, "\x00", "/")
		e := t.files[name]
		h := &tar.Header{Name: name, Typeflag: e.kind, Linkname: e.link, Mode: e.mode, Uid: e.uid, Gid: e.gid}
		if e.data != nil {
			if prev, ok := first[e.data]; ok {
				h.Typeflag, h.Linkname = tar.TypeLink, prev
			} else {
				first[e.data] = name
				h.Typeflag, h.Linkname, h.Size = tar.TypeReg, "", e.data.Size()
			}
		}
		var hdrBytes discardCounter
		tw := tar.NewWriter(&hdrBytes)
		if err := WriteHeader(tw, h); err != nil {
			return err
		}
		total += int64(hdrBytes)
		if h.Typeflag == tar.TypeReg && h.Size > 0 {
			total += (h.Size + 511) &^ 511
		}
		if total > maxOutput {
			return errors.New("root output exceeds byte limit")
		}
	}
	if total+1024 > maxOutput {
		return errors.New("root output exceeds byte limit")
	}
	return nil
}

func (t *tree) write(ctx context.Context, names []string, w io.Writer) error {
	first := make(map[*io.SectionReader]string)
	tw := tar.NewWriter(w)
	buf := make([]byte, 256<<10)
	for _, key := range names {
		if err := ctx.Err(); err != nil {
			return err
		}
		name := strings.ReplaceAll(key, "\x00", "/")
		e := t.files[name]
		h := &tar.Header{Name: name, Typeflag: e.kind, Linkname: e.link, Mode: e.mode, Uid: e.uid, Gid: e.gid}
		if e.data != nil {
			if prev, ok := first[e.data]; ok {
				h.Typeflag, h.Linkname = tar.TypeLink, prev
			} else {
				first[e.data] = name
				h.Typeflag, h.Linkname, h.Size = tar.TypeReg, "", e.data.Size()
			}
		}
		if err := WriteHeader(tw, h); err != nil {
			return err
		}
		if h.Typeflag == tar.TypeReg {
			if _, err := io.CopyBuffer(tw, io.NewSectionReader(e.data, 0, h.Size), buf); err != nil {
				return err
			}
		}
	}
	return tw.Close()
}
