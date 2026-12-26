package imagebuild

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"scuro/internal/arch"
	"scuro/internal/systemlist"
)

// Building a system image needs about a hundred Debian packages. debootstrap
// downloads them one at a time, and a pinned build takes them from the slow
// snapshot archive. So the build asks debootstrap for the list first, downloads
// several packages at a time into a folder it keeps, and lets debootstrap take
// them from there. debootstrap still checks the archive's signature and every
// package itself: a wrong file in the folder is downloaded again.

// parallelDownloads is how many packages are downloaded at a time.
const parallelDownloads = 4

// systemSource is the archive a system image is built from.
type systemSource struct {
	arch     string // of the packages, as Debian and Go name it
	release  string
	snapshot string // empty: the live archive
	pinned   bool
	mirror   string   // the archive debootstrap reads
	archives []string // where each package may come from, in order
}

// systemSource reads the release and snapshot of a spec, or their defaults.
func (b *Builder) systemSource(s *Spec) (*systemSource, error) {
	confB, err := os.ReadFile(filepath.Join(b.Root, MkosiDir, "mkosi.conf"))
	if err != nil {
		return nil, err
	}
	src := &systemSource{arch: arch.Host(), release: confValue(string(confB), "Release"), snapshot: confValue(string(confB), "Snapshot")}
	if s.Release != "" {
		src.release = s.Release
	}
	if s.Snapshot != "" {
		src.snapshot = s.Snapshot
	}
	src.mirror, src.archives = debianArchive, []string{debianArchive}
	if src.pinned = src.snapshot != "" && !b.Unpinned; src.pinned {
		src.mirror = debianSnapshot + src.snapshot
		src.archives = append(src.archives, src.mirror)
	}
	return src, nil
}

// debootstrapArgs are the arguments that choose the packages. The target may
// hold the archive's index already.
func (src *systemSource) debootstrapArgs(s *Spec, target string) []string {
	include := append([]string{"ca-certificates"}, s.System.Packages...)
	return []string{"--keep-debootstrap-dir", "--variant=" + systemBaseVariant, "--arch=" + src.arch,
		"--include=" + strings.Join(include, ","), src.release, target, src.mirror}
}

// debDir is the folder that keeps downloaded packages between builds. An
// unchanged package is used again after the snapshot moves.
func (b *Builder) debDir() string { return filepath.Join(b.Root, "build", "debian-packages") }

// DownloadSystem downloads the packages that the image of spec needs, without
// building it. It needs no administrator access.
func (b *Builder) DownloadSystem(s *Spec) error {
	if s.System == nil {
		return fmt.Errorf("the image %s has no system packages to download", s.Name)
	}
	src, err := b.systemSource(s)
	if err != nil {
		return err
	}
	_, err = b.downloadSystem(src, s)
	return err
}

// downloadSystem fills debDir with the packages of the system and of the
// installer. It returns a folder with the package index, for debootstrap.
func (b *Builder) downloadSystem(src *systemSource, s *Spec) (string, error) {
	key := "live"
	if src.pinned {
		key = src.snapshot
	}
	index := filepath.Join(b.debDir(), "index-"+src.release+"-"+key)
	if !src.pinned {
		// debootstrap keeps an index that is already there. A snapshot never
		// changes, but the live archive does.
		if err := os.RemoveAll(index); err != nil {
			return "", err
		}
	}
	if err := os.MkdirAll(index, 0o755); err != nil {
		return "", err
	}
	var out, log bytes.Buffer
	argv := append([]string{"debootstrap", "--print-debs"}, src.debootstrapArgs(s, index)...)
	if err := b.Run.Run(Cmd{Argv: argv, Stdout: &out, Stderr: &log}); err != nil {
		return "", fmt.Errorf("debootstrap: %w: %s", err, lastLine(log.String()))
	}
	names := strings.Fields(out.String())
	if len(names) == 0 {
		return "", errors.New("debootstrap listed no packages")
	}
	lists, err := filepath.Glob(filepath.Join(index, "var/lib/apt/lists/*_Packages"))
	if err != nil || len(lists) != 1 {
		return "", errors.New("debootstrap left no single package index")
	}
	data, err := os.ReadFile(lists[0])
	if err != nil {
		return "", err
	}
	all, err := systemlist.ParseAll(bytes.NewReader(data))
	if err != nil {
		return "", err
	}
	pkgs := map[string]systemlist.Package{}
	for name, vs := range all {
		pkgs[name] = newest(vs)
	}
	tools, err := systemlist.Closure(pkgs, mkfsPackage)
	if err != nil {
		return "", err
	}
	names = slices.Concat(names, systemTools, tools)
	slices.Sort(names)
	names = slices.Compact(names)

	var (
		work = make(chan systemlist.Package)
		wg   sync.WaitGroup
		mu   sync.Mutex
		errs []error
	)
	for range parallelDownloads {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for p := range work {
				if _, err := b.fetchChecked(src.archives, p); err != nil {
					mu.Lock()
					errs = append(errs, err)
					mu.Unlock()
				}
			}
		}()
	}
	for _, n := range names {
		if p, ok := pkgs[n]; ok {
			work <- p
		}
	}
	close(work)
	wg.Wait()
	if len(errs) > 0 {
		return "", fmt.Errorf("%d of %d packages: %w", len(errs), len(names), errs[0])
	}
	b.Log.note("%d packages ready in %s", len(names), b.debDir())

	// Only the current index is kept: one is about 60 MB.
	old, _ := filepath.Glob(filepath.Join(b.debDir(), "index-*"))
	for _, dir := range old {
		if dir != index {
			_ = os.RemoveAll(dir)
		}
	}
	return index, nil
}

// newest is the package with the highest version. An archive index lists some
// packages once per version.
func newest(vs []systemlist.Package) systemlist.Package {
	best := vs[0]
	for _, p := range vs[1:] {
		if versionLess(best.Version, p.Version) {
			best = p
		}
	}
	return best
}

func lastLine(s string) string {
	s = strings.TrimSpace(s)
	return s[strings.LastIndex(s, "\n")+1:]
}

// debFile is the name debootstrap gives a package in its cache folder.
func debFile(p systemlist.Package) string {
	return strings.Replace(p.Name+"_"+p.Version+"_"+p.Architecture+".deb", ":", "%3a", 1)
}

// fetchChecked returns an archive package that matches the index, from the
// folder of kept packages or from the first archive that has it.
func (b *Builder) fetchChecked(archives []string, p systemlist.Package) ([]byte, error) {
	if err := p.Check(); err != nil {
		return nil, err
	}
	matches := func(data []byte) bool {
		sum := sha256.Sum256(data)
		return int64(len(data)) == p.Size && hex.EncodeToString(sum[:]) == p.SHA256
	}
	name := debFile(p)
	if strings.ContainsRune(name, '/') {
		return nil, fmt.Errorf("%s has a version that cannot be a file name: %q", p.Name, p.Version)
	}
	kept := filepath.Join(b.debDir(), name)
	if data, err := os.ReadFile(kept); err == nil && matches(data) {
		return data, nil
	}
	sleep := b.Sleep
	if sleep == nil {
		sleep = time.Sleep
	}
	var lastErr error
	for _, wait := range []time.Duration{2, 4, 8, 0} {
		again := false
		for _, a := range archives {
			url := strings.TrimSuffix(a, "/") + "/" + p.Filename
			data, err := b.fetch(url)
			if err == nil {
				if !matches(data) {
					lastErr = fmt.Errorf("%s does not match the archive's signed index", url)
					continue
				}
				return data, keepFile(kept, data)
			}
			lastErr = fmt.Errorf("could not download %s: %w", url, err)
			again = again || mayWorkLater(err)
		}
		if !again || wait == 0 {
			break
		}
		b.Log.warn("%v, trying again in %ds", lastErr, int(wait))
		sleep(wait * time.Second)
	}
	return nil, lastErr
}

// mayWorkLater reports whether a failed download is worth another try. A
// server that says a file is not there will say so again.
func mayWorkLater(err error) bool {
	var st httpStatus
	return !errors.As(err, &st) || st < 400 || st >= 500 || st == 408 || st == 429
}

// keepFile writes data to path in one step, so a stopped build leaves no
// half-written package.
func keepFile(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".part-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(data)
	if err == nil {
		err = f.Chmod(0o644)
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}
