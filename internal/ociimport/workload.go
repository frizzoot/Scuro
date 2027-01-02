package ociimport

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"

	"scuro/internal/roottar"
	"scuro/internal/translation"
	"scuro/internal/workload"
)

const defaultPath = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

// WorkloadOptions describe numeric image ownership and explicit scratch mounts.
type WorkloadOptions struct {
	Metadata      map[string]Entry // numeric ownership recorded from the image layers
	WritablePaths []string         // explicit, ephemeral scratch-backed directories
}

// WorkloadWithOptions uses the numeric ownership serialized into the image.
func (img *Image) WorkloadWithOptions(root string, opts WorkloadOptions) (w *workload.File, notes []string, err error) {
	c := img.Config.Config
	argv := append(append([]string{}, c.Entrypoint...), c.Cmd...)
	if len(argv) == 0 {
		return nil, nil, errors.New("the image sets no entrypoint or command, so there is nothing to run")
	}
	w = &workload.File{Env: append([]string{}, c.Env...), Dir: "/"}
	if c.WorkingDir != "" {
		if !path.IsAbs(c.WorkingDir) {
			return nil, nil, fmt.Errorf("working directory %q is not absolute", c.WorkingDir)
		}
		w.Dir = c.WorkingDir
	}
	uid, gid, note, err := resolveUser(root, c.User)
	if err != nil {
		return nil, nil, err
	}
	if note != "" {
		notes = append(notes, note)
	}
	w.UID, w.GID = uid, gid
	guest, err := os.OpenRoot(root)
	if err != nil {
		return nil, nil, err
	}
	defer guest.Close()
	// Canonicalize before checking protected prefixes, preventing aliases
	// through /var/run or another publisher-controlled symlink.
	for _, p := range opts.WritablePaths {
		if err := workload.ValidateWritablePaths([]string{p}); err != nil {
			return nil, nil, err
		}
		rel, fi, err := guestPath(guest, p, nil)
		if err != nil {
			return nil, nil, fmt.Errorf("writable path %q: %w", p, err)
		}
		if !fi.IsDir() {
			return nil, nil, fmt.Errorf("writable path %q is not a directory", p)
		}
		w.WritablePaths = append(w.WritablePaths, "/"+rel)
	}
	if err := workload.ValidateWritablePaths(w.WritablePaths); err != nil {
		return nil, nil, err
	}
	access := &guestAccess{uid: uid, gid: gid, metadata: opts.Metadata, writable: w.WritablePaths}
	wdRel, wd, err := guestPath(guest, w.Dir, access)
	if err != nil {
		return nil, nil, fmt.Errorf("working directory %q: %w", w.Dir, err)
	}
	if !wd.IsDir() || !access.executable(wdRel, wd) {
		return nil, nil, fmt.Errorf("working directory %q is not a searchable directory", w.Dir)
	}
	prog, err := findProgramFor(guest, argv[0], w.Env, w.Dir, access)
	if err != nil {
		return nil, nil, err
	}
	rel, _, err := guestPath(guest, prog, nil)
	if err != nil {
		return nil, nil, err
	}
	if rel == "usr/lib/scuro/agent" || rel == "etc/scuro/workload.json" {
		return nil, nil, fmt.Errorf("program %q is replaced by Scuro during preparation", prog)
	}
	for _, p := range w.WritablePaths {
		if pathInside("/"+rel, p) {
			return nil, nil, fmt.Errorf("program %q is under writable path %q, which is mounted noexec", prog, p)
		}
	}
	argv[0] = prog
	w.Argv = argv
	return w, notes, nil
}

func findProgramFor(guest *os.Root, name string, env []string, dir string, access *guestAccess) (string, error) {
	check := func(p string) error {
		rel, fi, err := guestPath(guest, p, access)
		if err != nil {
			return err
		}
		if !fi.Mode().IsRegular() || !access.executable(rel, fi) {
			return fmt.Errorf("not a regular file executable by the non-root workload")
		}
		return nil
	}
	if name == "" {
		return "", errors.New("the image sets an empty program")
	}
	if path.IsAbs(name) || strings.Contains(name, "/") {
		p := name
		if !path.IsAbs(p) {
			p = strings.TrimRight(dir, "/") + "/" + p
		}
		if err := check(p); err != nil {
			return "", fmt.Errorf("program %q: %w", p, err)
		}
		var display []string
		for _, component := range strings.Split(p, "/") {
			if component != "" && component != "." {
				display = append(display, component)
			}
		}
		return "/" + strings.Join(display, "/"), nil
	}
	search := defaultPath
	for _, e := range env {
		if v, ok := strings.CutPrefix(e, "PATH="); ok {
			search = v
		}
	}
	for _, d := range strings.Split(search, ":") {
		if !path.IsAbs(d) {
			continue
		}
		p := strings.TrimRight(d, "/") + "/" + name
		if check(p) == nil {
			return p, nil
		}
	}
	return "", fmt.Errorf("the program %q is not executable on the image's PATH", name)
}

// resolveUser maps the image's User setting to a numeric uid and gid. Scuro
// never runs a workload as root, so root becomes 1000:1000, with a note.
func resolveUser(root, user string) (uid, gid int, note string, err error) {
	u, g, _ := strings.Cut(user, ":")
	if u == "" {
		u = "0"
	}
	var pw *passwdEntry
	if n, e := strconv.Atoi(u); e == nil {
		uid = n
		pw = lookupPasswd(root, "", n)
	} else {
		if pw = lookupPasswd(root, u, -1); pw == nil {
			return 0, 0, "", fmt.Errorf("user %q is not in the image's /etc/passwd", u)
		}
		uid = pw.uid
	}
	switch {
	case g == "" && pw != nil:
		gid = pw.gid
	case g == "":
		gid = uid
	default:
		if n, e := strconv.Atoi(g); e == nil {
			gid = n
		} else if n, ok := lookupGroup(root, g); ok {
			gid = n
		} else {
			return 0, 0, "", fmt.Errorf("group %q is not in the image's /etc/group", g)
		}
	}
	if uid < 0 || gid < 0 || uint64(uid) >= 1<<32-1 || uint64(gid) >= 1<<32-1 {
		return 0, 0, "", errors.New("user and group IDs must fit Linux credentials and cannot use the reserved all-ones ID")
	}
	if uid == 0 || gid == 0 {
		note = "the image runs as root. Scuro never runs a workload as root, so it runs as 1000:1000 and files it needs to write may be refused"
		return 1000, 1000, note, nil
	}
	return uid, gid, "", nil
}

type passwdEntry struct {
	name     string
	uid, gid int
}

// readSmall reads a bounded regular file using only guest-rooted lookups.
func readSmall(root, rel string) ([]byte, bool) {
	guest, err := os.OpenRoot(root)
	if err != nil {
		return nil, false
	}
	defer guest.Close()
	resolved, fi, err := guestPath(guest, rel, nil)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > 4<<20 {
		return nil, false
	}
	f, err := guest.Open(resolved)
	if err != nil {
		return nil, false
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, (4<<20)+1))
	return b, err == nil && len(b) <= 4<<20
}

func fields(data []byte, fn func(f []string) bool) {
	sc := bufio.NewScanner(strings.NewReader(string(data)))
	for sc.Scan() {
		f := strings.Split(sc.Text(), ":")
		if len(f) >= 4 && !strings.HasPrefix(f[0], "#") && fn(f) {
			return
		}
	}
}

func lookupPasswd(root, name string, uid int) *passwdEntry {
	data, ok := readSmall(root, "etc/passwd")
	if !ok {
		return nil
	}
	var out *passwdEntry
	fields(data, func(f []string) bool {
		u, e1 := strconv.Atoi(f[2])
		g, e2 := strconv.Atoi(f[3])
		if e1 != nil || e2 != nil {
			return false
		}
		if (name != "" && f[0] == name) || (name == "" && u == uid) {
			out = &passwdEntry{f[0], u, g}
			return true
		}
		return false
	})
	return out
}

func lookupGroup(root, name string) (int, bool) {
	data, ok := readSmall(root, "etc/group")
	if !ok {
		return 0, false
	}
	gid, found := 0, false
	fields(data, func(f []string) bool {
		if n, err := strconv.Atoi(f[2]); err == nil && f[0] == name {
			gid, found = n, true
		}
		return found
	})
	return gid, found
}

// PrepareTree adds what Scuro needs to an unpacked tree: the guest agent as
// PID 1's program, the mount points, and the workload file. It never replaces
// anything the image already has except the agent and the workload file.
func PrepareTree(root string, agentBin io.Reader, w *workload.File) error {
	for _, d := range roottar.MountPoints() {
		p := filepath.Join(root, d)
		fi, err := os.Lstat(p)
		switch {
		case os.IsNotExist(err):
			if err := os.Mkdir(p, 0o755); err != nil {
				return err
			}
		case err != nil:
			return err
		case !fi.IsDir():
			return fmt.Errorf("/%s in the image is not a directory", d)
		}
	}
	for _, d := range []string{"usr", "usr/lib", "usr/lib/scuro", "etc", "etc/scuro"} {
		p := filepath.Join(root, d)
		fi, err := os.Lstat(p)
		switch {
		case os.IsNotExist(err):
			mode := os.FileMode(0o755)
			if d == "etc/scuro" {
				mode = 0o700
			}
			if err := os.Mkdir(p, mode); err != nil {
				return err
			}
		case err != nil:
			return err
		case !fi.IsDir():
			return fmt.Errorf("/%s in the image is not a directory (a symlink there is not allowed)", d)
		}
	}
	if err := writeNew(filepath.Join(root, "usr/lib/scuro/agent"), agentBin, 0o755); err != nil {
		return err
	}
	// Only a build for another processor has this file, and only the host writes it.
	if err := os.RemoveAll(filepath.Join(root, translation.Path)); err != nil {
		return err
	}
	data, err := json.MarshalIndent(w, "", "  ")
	if err != nil {
		return err
	}
	if err := writeNew(filepath.Join(root, "etc/scuro/workload.json"), strings.NewReader(string(data)+"\n"), 0o644); err != nil {
		return err
	}
	// The same check the guest runs at boot.
	if _, err := workload.Load(filepath.Join(root, "etc/scuro/workload.json")); err != nil {
		return err
	}
	return nil
}

func writeNew(p string, r io.Reader, mode os.FileMode) error {
	if err := os.RemoveAll(p); err != nil {
		return err
	}
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = io.Copy(f, r)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Chmod(p, mode)
}
