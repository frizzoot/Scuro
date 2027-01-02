package imagebuild

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"scuro/internal/arch"
	"scuro/internal/buildinspect"
	"scuro/internal/digest"
	"scuro/internal/imagefiles"
	"scuro/internal/kernelstore"
	"scuro/internal/packageinventory"
	"scuro/internal/workload"
)

// Logger receives progress. Any field may be nil.
type Logger struct {
	Step func(format string, a ...any)
	Note func(format string, a ...any)
	OK   func(format string, a ...any)
	Warn func(format string, a ...any)
}

func (l Logger) step(f string, a ...any) { call(l.Step, f, a) }
func (l Logger) note(f string, a ...any) { call(l.Note, f, a) }
func (l Logger) ok(f string, a ...any)   { call(l.OK, f, a) }
func (l Logger) warn(f string, a ...any) { call(l.Warn, f, a) }

func call(fn func(string, ...any), f string, a []any) {
	if fn != nil {
		fn(f, a...)
	}
}

// Builder builds images from specs.
type Builder struct {
	needs    Needs  // what the image being built declares (Resolved.Needs)
	programs string // the same for the processor of its programs (Spec.Programs)
	Root     string // Scuro source tree or extracted prebuilt release
	// RootTar streams a sanitized tree with numeric guest ownership. When
	// absent, source builds retain their historical --all-root behavior.
	RootTar func(io.Writer) error
	Run     Runner
	Log     Logger
	// Compression selects the EROFS compressor for builds from a verified
	// managed kernel. The zero value prefers LZ4HC.
	Compression string
	Unpinned    bool // build from the live archive; the image is not reproducible
	// Install puts the finished image in InstallDir for the helper to run.
	Install    bool
	InstallDir string // default /var/lib/scuro/images
	// MinReleaseDir is where the helper records the newest release used of
	// each image (rollback protection). Installing raises it to the new
	// image's release, so older builds stop starting at once.
	MinReleaseDir string // default /var/lib/scuro/min-release
	// DeferMinRelease leaves that record as it is. The helper raises it when a
	// VM first starts the new image, so machines whose vault is sealed to the
	// previous build can still start until their key moves.
	DeferMinRelease bool
	// Replaces is the manifest digest of the only build that Publish may
	// replace. Empty: it may replace any. Publisher is the ID of the key that
	// must have signed that build and the new one.
	Replaces, Publisher string
	// ProgramsReady says that PreparePrograms already ran for Root, so that a
	// caller that builds several images does it once.
	ProgramsReady bool
	// Sign signs the manifest in dir for the named image.
	Sign func(dir, name string) error
	// BeforePublish, if set, can still stop the publication of a signed image.
	BeforePublish func() error
	// Published, if set, gets the directory of a signed image and its compression
	// just before the publication. It returns what to do after the publication,
	// which gets the result.
	Published func(dir, compression string) func(error)
	// Fetch downloads a URL. Default: HTTP GET with a 5 minute timeout.
	Fetch func(url string) ([]byte, error)
	// Sleep is used between download retries.
	Sleep func(time.Duration)
	// Helper is the absolute path of the root-owned scuro-helper that
	// publishes the image and reads its package inventory. Empty means the
	// one built in Root/bin, for a source or release directory. A build in a
	// user's state directory must name the installed one: a program in a directory
	// the user can write is never run with sudo.
	Helper string
	// Agent is the guest agent that Assemble's tree holds. Empty means the
	// one in Root/bin.
	Agent string
}

// agentIdentity is the manifest's agent_sha256: the identity of the guest agent
// in the image. "" means that the agent was built without one.
func (b *Builder) agentIdentity() string {
	path := b.Agent
	if path == "" {
		path = filepath.Join(b.Root, "bin", "scuro-agent")
	}
	id, err := buildinspect.Inspect(path)
	if err != nil {
		return ""
	}
	return id.Agent
}

// checkHelper refuses a named helper that is not an absolute path, before
// anything runs with sudo.
func (b *Builder) checkHelper() error {
	if b.Helper != "" && !filepath.IsAbs(b.Helper) {
		return fmt.Errorf("the helper path %s is not absolute", b.Helper)
	}
	return nil
}

// helper is the scuro-helper program that runs with sudo.
func (b *Builder) helper(root string) string {
	if b.Helper != "" {
		return b.Helper
	}
	return filepath.Join(root, "bin", "scuro-helper")
}

// PackagedRoot identifies a release tree with its shipped CPU bundle.
// A source checkout continues to build the programs from source.
func PackagedRoot(root string) bool {
	if _, err := os.Stat(filepath.Join(root, "Makefile")); !errors.Is(err, os.ErrNotExist) {
		return false
	}
	st, err := os.Stat(filepath.Join(root, "release", "cpu.tar"))
	return err == nil && st.Mode().IsRegular()
}

// PreparePrograms makes the matching guest agent and helper available for a build.
func (b *Builder) PreparePrograms() error {
	if b.ProgramsReady {
		return nil
	}
	if PackagedRoot(b.Root) {
		for _, name := range []string{"scuro-agent", "scuro-helper"} {
			path := filepath.Join(b.Root, "bin", name)
			st, err := os.Stat(path)
			if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0111 == 0 {
				return fmt.Errorf("release builder is missing executable %s", path)
			}
		}
		b.Log.step("Using the packaged Scuro programs")
		return nil
	}
	b.Log.step("Building the Scuro programs")
	if err := b.Run.Run(Cmd{Argv: []string{"make", "build"}, Dir: b.Root}); err != nil {
		return fmt.Errorf("make build: %w", err)
	}
	return nil
}

// Resolved is a spec with every path expanded and checked.
type Resolved struct {
	Spec Spec
	// BuilderSource and KernelProblem are populated by builder previews.
	BuilderSource string
	// BuilderSecuritySource is the archive of the release's security updates
	// from the same date. It is empty for a release without them.
	BuilderSecuritySource string
	BuilderWorkload       *workload.File
	KernelProblem         string
	Kernel                string
	kernelInfo            *kernelstore.Info // verified generation, nil for an explicit path
	Workload              string
	Files                 []File // Src expanded
	Trees                 []string
	NVIDIADir             string // build/nvidia/VERSION, when Spec.NVIDIA is set
	// SystemTree is the expanded system.tree, when the spec has one.
	SystemTree string
	// Needs is what the signed manifest declares (see Spec.Needs).
	Needs Needs
}

// Resolve expands paths and checks that every input exists and matches its
// checksum, so a build fails before any slow step.
func (b *Builder) Resolve(s *Spec) (*Resolved, error) {
	return b.resolve(s, false, false)
}

func (b *Builder) resolve(s *Spec, portable, kernelPreview bool) (*Resolved, error) {
	if err := s.Validate(); err != nil {
		return nil, err
	}
	if s.Programs() != "" && !portable {
		return nil, fmt.Errorf("an image with programs for %s needs the isolated builder (-backend builder)", s.Architecture)
	}
	if s.NVIDIA != "" && PackagedRoot(b.Root) {
		return nil, errors.New("building an NVIDIA image uses the GPU tools in a Scuro source checkout. Pass -root DIR")
	}
	r := &Resolved{Spec: *s}
	var err error
	if _, err := LoadDefaults(b.Root); err != nil {
		return nil, err
	}
	if kernelstore.Kind(s.Kernel) {
		info, e := kernelstore.Default().Current(s.Kernel)
		if e != nil {
			err := fmt.Errorf("signed %s kernel: %w", s.Kernel, e)
			if !kernelPreview {
				return nil, err
			}
			r.KernelProblem = err.Error()
		}
		if e == nil {
			r.kernelInfo = info
			r.Kernel = info.Path // immutable generation, never a mutable selection path
			if s.NVIDIA != "" {
				if e := b.checkManagedModules(s, info); e != nil {
					return nil, e
				}
			}
		}
	} else if r.Kernel, err = ExpandPath(s.Kernel, b.Root); err != nil {
		return nil, err
	}
	if r.KernelProblem == "" {
		if st, e := os.Stat(r.Kernel); e != nil || !st.Mode().IsRegular() {
			return nil, fmt.Errorf("kernel %s: not a file", r.Kernel)
		}
	}
	if s.Workload != "" {
		if r.Workload, err = ExpandPath(s.Workload, b.Root); err != nil {
			return nil, err
		}
		if st, e := os.Stat(r.Workload); e != nil || !st.Mode().IsRegular() {
			return nil, fmt.Errorf("workload %s: not a file", r.Workload)
		}
	}
	for _, f := range s.Files {
		src, err := ExpandPath(f.Src, b.Root)
		if err != nil {
			return nil, err
		}
		if strings.ContainsAny(src, " \t\n") {
			return nil, fmt.Errorf("file %s: no spaces in paths, please", src)
		}
		if st, e := os.Stat(src); e != nil || !st.Mode().IsRegular() {
			return nil, fmt.Errorf("file %s: not a file", src)
		}
		if f.SHA256 != "" {
			got, err := digest.FileHex(src)
			if err != nil {
				return nil, err
			}
			if got != f.SHA256 {
				return nil, fmt.Errorf("%s does not have the expected checksum (want %s, have %s)", src, f.SHA256, got)
			}
		}
		r.Files = append(r.Files, File{Src: src, Dest: f.Dest, SHA256: f.SHA256})
	}
	for _, t := range s.Trees {
		dir, err := ExpandPath(t, b.Root)
		if err != nil {
			return nil, err
		}
		if strings.ContainsAny(dir, " \t\n") {
			return nil, fmt.Errorf("tree %s: no spaces in paths, please", dir)
		}
		if st, e := os.Stat(dir); e != nil || !st.IsDir() {
			return nil, fmt.Errorf("tree %s: not a directory", dir)
		}
		r.Trees = append(r.Trees, dir)
	}
	if s.Needs != nil {
		r.Needs = *s.Needs
	}
	if r.Workload != "" {
		if w, err := workload.Load(r.Workload); err == nil {
			r.Needs.Vault = r.Needs.Vault || w.MachineRoot()
			r.Needs.Scratch = r.Needs.Scratch || len(w.WritablePaths) > 0
		}
	}
	if s.System != nil {
		r.Needs.Vault = true
		w, err := workload.Load(r.Workload)
		if err != nil {
			return nil, err
		}
		if !w.MachineRoot() {
			return nil, fmt.Errorf("system: %s must say \"root\": \"vault\"", r.Workload)
		}
		if s.System.Tree != "" {
			if r.SystemTree, err = ExpandPath(s.System.Tree, b.Root); err != nil {
				return nil, err
			}
			if st, e := os.Stat(r.SystemTree); e != nil || !st.IsDir() {
				return nil, fmt.Errorf("system tree %s: not a directory", r.SystemTree)
			}
		}
	}
	if s.NVIDIA != "" {
		r.NVIDIADir = filepath.Join(b.Root, "build", "nvidia", s.NVIDIA)
		kernelHash, e := digest.FileHex(r.Kernel)
		if e != nil {
			return nil, e
		}
		keyed := filepath.Join(r.NVIDIADir, kernelHash)
		if kernelstore.Kind(s.Kernel) {
			r.NVIDIADir = keyed
		} else if st, e := os.Stat(keyed); e == nil && st.IsDir() {
			r.NVIDIADir = keyed
		}
		for _, m := range nvidiaModules(s) {
			if _, e := os.Stat(filepath.Join(r.NVIDIADir, m+".ko")); e != nil {
				return nil, fmt.Errorf("missing %s/%s.ko. Run images/gpu/build-nvidia-modules.sh first", r.NVIDIADir, m)
			}
		}
	}
	return r, nil
}

// NVIDIAVersions lists the driver versions whose guest modules are built.
func NVIDIAVersions(root string) []string {
	ents, _ := os.ReadDir(filepath.Join(root, "build", "nvidia"))
	var out []string
	for _, e := range ents {
		if !e.IsDir() || !nvidiaRE.MatchString(e.Name()) {
			continue
		}
		d := filepath.Join(root, "build", "nvidia", e.Name())
		dirs := []string{d} // explicit custom kernels may still use the old shared cache
		generations, _ := os.ReadDir(d)
		for _, g := range generations {
			if g.IsDir() && len(g.Name()) == 64 {
				dirs = append(dirs, filepath.Join(d, g.Name()))
			}
		}
		for _, dir := range dirs {
			_, e1 := os.Stat(filepath.Join(dir, "nvidia.ko"))
			_, e2 := os.Stat(filepath.Join(dir, "nvidia-uvm.ko"))
			if e1 == nil && e2 == nil {
				out = append(out, e.Name())
				break
			}
		}
	}
	return out
}

// Release is the Debian release a spec builds from: its own, else the one
// pinned for all images.
func Release(root string, s *Spec) string {
	if s.Release != "" {
		return s.Release
	}
	d, _ := LoadDefaults(root)
	return d.Release
}

func confValue(conf, key string) string {
	m := regexp.MustCompile(`(?m)^` + key + `=(.*)$`).FindStringSubmatch(conf)
	if m == nil {
		return ""
	}
	return strings.TrimSpace(m[1])
}

func (b *Builder) sudo(argv ...string) error { return b.Run.Run(Cmd{Argv: argv, Sudo: true}) }
func (b *Builder) probe(argv ...string) bool {
	return b.Run.Run(Cmd{Argv: argv, Sudo: true, Quiet: true}) == nil
}
func (b *Builder) fetch(url string) ([]byte, error) {
	if b.Fetch != nil {
		return b.Fetch(url)
	}
	c := http.Client{Timeout: 300 * time.Second}
	resp, err := c.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, httpStatus(resp.StatusCode)
	}
	return readUpTo(resp.Body, maxDownload)
}

// Limits for one download and for an index after unpacking. Both are read
// into memory. Debian's own index unpacks to about 60 MB.
const (
	maxDownload = 1 << 30
	maxIndex    = 512 << 20
)

func readUpTo(r io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err == nil && int64(len(data)) > limit {
		return nil, fmt.Errorf("larger than %d MB", limit>>20)
	}
	return data, err
}

// Build runs the whole pipeline for a spec.
func (b *Builder) Build(spec *Spec) error {
	if err := b.checkHelper(); err != nil {
		return err
	}
	if err := b.checkSource(); err != nil {
		return err
	}
	r, err := b.Resolve(spec)
	if err != nil {
		return err
	}
	s := &r.Spec
	b.needs = r.Needs
	if s.System != nil {
		return b.buildSystem(r)
	}
	root := b.Root
	mk := filepath.Join(root, MkosiDir)

	if err := b.PreparePrograms(); err != nil {
		return err
	}
	agent, err := os.ReadFile(filepath.Join(root, "bin", "scuro-agent"))
	if err != nil {
		return err
	}
	extra := filepath.Join(mk, "mkosi.extra")
	if err := os.MkdirAll(filepath.Join(extra, "usr", "lib", "scuro"), 0o755); err != nil {
		return err
	}
	// These public runtime paths enter the guest with their source modes.
	// MkdirAll's mode is filtered by the caller's umask, which may be 077.
	// Keep the guest's programs reachable by its
	// unprivileged workload without relaxing private /etc/scuro contents.
	for _, dir := range []string{extra, filepath.Join(extra, "usr"), filepath.Join(extra, "usr", "lib"), filepath.Join(extra, "usr", "lib", "scuro")} {
		if err := os.Chmod(dir, 0755); err != nil {
			return err
		}
	}
	if err := os.WriteFile(filepath.Join(extra, "usr", "lib", "scuro", "agent"), agent, 0o755); err != nil {
		return err
	}
	if err := os.Chmod(filepath.Join(extra, "usr", "lib", "scuro", "agent"), 0o755); err != nil {
		return err
	}
	for _, d := range []string{"proc", "sys", "dev", "run", "tmp", "scratch", "vault", "models", "data", "driver"} {
		if err := os.MkdirAll(filepath.Join(extra, d), 0o755); err != nil {
			return err
		}
	}

	confB, err := os.ReadFile(filepath.Join(mk, "mkosi.conf"))
	if err != nil {
		return err
	}
	conf := string(confB)
	snapshot := confValue(conf, "Snapshot")
	release := confValue(conf, "Release")
	var add []string
	// The spec overrides the distribution's defaults. The source date follows the
	// snapshot, so the same snapshot always gives the same file timestamps.
	if s.Release != "" {
		release = s.Release
		add = append(add, "--release="+s.Release)
	}
	if s.Snapshot != "" {
		snapshot = s.Snapshot
		add = append(add, "--snapshot="+s.Snapshot)
		if t, err := time.Parse("20060102T150405Z", s.Snapshot); err == nil {
			add = append(add, "--source-date-epoch="+strconv.FormatInt(t.Unix(), 10))
		}
	}
	repos := s.Repos
	if s.NVIDIA != "" {
		// Debian's CUDA libraries, which GPU programs link against, are in
		// non-free. The driver itself comes from NVIDIA's archive.
		repos = withRepos(repos, "non-free")
	}
	for _, rp := range repos {
		add = append(add, "--repositories="+rp)
	}
	for _, p := range s.Packages {
		add = append(add, "--package="+p)
	}
	if b.Unpinned {
		b.Log.warn("building from the live archive, so the image is NOT reproducible")
		snapshot = "unpinned-" + time.Now().UTC().Format("20060102")
		add = append(add, "--snapshot=")
	} else if snapshot == "" {
		b.Log.warn("no pinned snapshot (set Snapshot= in mkosi.conf or \"snapshot\" in the spec), so the image is NOT reproducible")
		snapshot = "live-" + time.Now().UTC().Format("20060102")
	}
	// Keep each release's cached package indexes apart.
	snapshot = release + "-" + snapshot

	var nvPkgs []string
	if s.NVIDIA != "" {
		if nvPkgs, err = b.prepareNVIDIA(filepath.Join(root, "build", "nvidia-apt", release), release, s.NVIDIA); err != nil {
			return err
		}
	}

	// Package indexes are fixed by the pinned snapshot, so fetch them once per
	// snapshot and set of components.
	cacheDir := "/var/cache/mkosi/scuro"
	cacheKey := snapshot
	for _, rp := range repos {
		cacheKey += "-" + rp
	}
	if s.NVIDIA != "" {
		// NVIDIA's archive has no snapshots, so its index is kept per driver.
		cacheKey += "-nvidia-" + s.NVIDIA
	}
	add = append(add, "--cache-directory="+cacheDir, "--cache-key="+cacheKey)
	synced := filepath.Join(cacheDir, cacheKey+".synced")
	if b.probe("test", "-f", synced) {
		add = append(add, "--cache-only=metadata")
	}

	b.Log.step("Building the root filesystem with mkosi")
	if err := os.MkdirAll(filepath.Join(mk, "mkosi.output"), 0o755); err != nil {
		return err
	}
	// Keep the package database until our final file/tree additions are complete.
	// The capture tool removes it only after embedding a valid inventory.
	argv := append([]string{"mkosi", "-f", "--clean-package-metadata=no"}, nvPkgs...)
	argv = append(argv, add...)
	argv = append(argv, "build")
	if err := b.Run.Run(Cmd{Argv: argv, Dir: mk, Sudo: true}); err != nil {
		return fmt.Errorf("mkosi: %w", err)
	}
	_ = b.sudo("touch", synced)
	tree := filepath.Join(mk, "mkosi.output", "rootfs")
	if st, e := os.Stat(tree); e != nil || !st.IsDir() {
		return fmt.Errorf("mkosi output not found at %s", tree)
	}

	b.Log.step("Adding your files")
	// Workload user (uid/gid 1000 in workload.json).
	if !b.probe("grep", "-q", "^scuro:", tree+"/etc/passwd") {
		home, shell := "/tmp", "/usr/sbin/nologin"
		if s.LoginHome != "" {
			home, shell = s.LoginHome, "/bin/bash"
		}
		line := "scuro:x:1000:1000::" + home + ":" + shell + "\n"
		if err := b.Run.Run(Cmd{Argv: []string{"tee", "-a", tree + "/etc/passwd"}, Sudo: true, Stdin: strings.NewReader(line), Quiet: true}); err != nil {
			return err
		}
		if err := b.Run.Run(Cmd{Argv: []string{"tee", "-a", tree + "/etc/group"}, Sudo: true, Stdin: strings.NewReader("scuro:x:1000:\n"), Quiet: true}); err != nil {
			return err
		}
	}
	if s.NVIDIA != "" {
		mods := tree + "/usr/lib/scuro/modules"
		if err := b.sudo("install", "-d", "-m", "0755", mods); err != nil {
			return err
		}
		args := []string{"install", "-m", "0644"}
		for _, m := range nvidiaModules(s) {
			args = append(args, r.NVIDIADir+"/"+m+".ko")
		}
		if err := b.sudo(append(args, mods+"/")...); err != nil {
			return err
		}
		if !b.probe("test", "-d", tree+"/usr/lib/firmware/nvidia/"+s.NVIDIA) {
			return fmt.Errorf("GSP firmware for %s missing from the image", s.NVIDIA)
		}
		bin := filepath.Join(root, "build", "vram-wipe")
		if err := b.Run.Run(Cmd{Argv: []string{"cc", "-O2", "-Wall", "-o", bin, filepath.Join(root, "images", "gpu", "vram-wipe.c")}}); err != nil {
			return fmt.Errorf("compiling vram-wipe: %w", err)
		}
		if err := b.sudo("install", "-m", "0755", bin, tree+"/usr/lib/scuro/vram-wipe"); err != nil {
			return err
		}
	}
	plan, err := json.Marshal(imagefiles.Plan{Trees: r.Trees, Files: planFiles(r.Files), Workload: r.Workload})
	if err != nil {
		return err
	}
	if err := b.Run.Run(Cmd{Argv: []string{b.helper(root), "add-files", "-root", tree}, Sudo: true, Stdin: bytes.NewReader(plan)}); err != nil {
		return fmt.Errorf("adding files to the image: %w", err)
	}
	if err := b.checkNvidiaSMI(tree); err != nil {
		return err
	}

	b.Log.step("Recording installed packages before metadata cleanup")
	var inventory bytes.Buffer
	if err := b.Run.Run(Cmd{Argv: []string{b.helper(root), "inventory", "-root", tree}, Sudo: true, Stdout: &inventory}); err != nil {
		return fmt.Errorf("package inventory: %w", err)
	}
	if _, err := packageinventory.Decode(inventory.Bytes()); err != nil {
		return fmt.Errorf("package inventory: %w", err)
	}
	return b.assembleInto(tree, s.Name, r.Kernel, inventory.Bytes(), "", "", r.kernelInfo)
}

func planFiles(files []File) []imagefiles.File {
	var out []imagefiles.File
	for _, f := range files {
		out = append(out, imagefiles.File(f))
	}
	return out
}

// Assemble turns a finished root tree into a signed dm-verity image: erofs,
// hash tree, manifest, signature and, if b.Install is set, the install with
// the rollback floor raised. Build uses it after mkosi; other importers
// (container images) use it for their own trees. name is the image name and
// kernel the guest kernel file. The tree must already hold the agent, the
// workload file and the mount points.
func (b *Builder) Assemble(tree, name, kernel string) error {
	if err := b.checkHelper(); err != nil {
		return err
	}
	// Importing an image containing a file with this name grants no inventory claim.
	// OCI imports keep their existing uncompressed format.
	copy := *b
	copy.needs, copy.programs = Needs{}, "" // only a spec declares these
	copy.Compression = "none"
	return copy.assembleInto(tree, name, kernel, nil, "", "", nil)
}

// A builder export already has an empty private output directory and a
// verified guest agent. The existing source and OCI paths use the named output.
func (b *Builder) assembleInto(tree, name, kernel string, inventory []byte, out, agentID string, target *kernelstore.Info) error {
	if !ValidName(name) {
		return fmt.Errorf("image name %q is not valid", name)
	}
	instRoot := b.InstallDir
	if instRoot == "" {
		instRoot = "/var/lib/scuro/images"
	}

	erofsFlags, err := b.erofsFlags(target)
	if err != nil {
		return err
	}
	b.Log.step("Making the dm-verity image")
	if out == "" {
		out = filepath.Join(b.Root, "build", "images", name)
		if err := os.RemoveAll(out); err != nil {
			return err
		}
		if err := os.MkdirAll(out, 0o755); err != nil {
			return err
		}
	}
	raw := filepath.Join(out, "root.raw")
	// Fixed timestamp and UUID so the same tree gives the same image.
	argv := []string{"mkfs.erofs", "-T0", "-U", "00000000-0000-0000-0000-000000000000"}
	argv = append(argv, erofsFlags...)
	if b.RootTar == nil {
		if err := b.sudo(append(argv, "--all-root", raw, tree)...); err != nil {
			return fmt.Errorf("mkfs.erofs: %w", err)
		}
	} else {
		if err := runStream(b.Run, Cmd{Argv: append(argv, "--tar=f", raw)}, b.RootTar); err != nil {
			return fmt.Errorf("mkfs.erofs tar input: %w", err)
		}
	}
	if b.RootTar == nil {
		if err := b.sudo("chown", strconv.Itoa(os.Getuid())+":"+strconv.Itoa(os.Getgid()), raw); err != nil {
			return err
		}
	}
	st, err := os.Stat(raw)
	if err != nil {
		return err
	}
	blocks := (st.Size() + 4095) / 4096
	if err := os.Truncate(raw, blocks*4096); err != nil {
		return err
	}
	// veritysetup would pick a random salt, changing the root hash on every
	// build. The salt only has to differ between images, so derive it from the
	// name and the data.
	salt, err := veritySalt(name, raw)
	if err != nil {
		return err
	}
	var vout bytes.Buffer
	err = b.Run.Run(Cmd{Argv: []string{"veritysetup", "format", "--data-blocks=" + strconv.FormatInt(blocks, 10),
		"--hash-offset=" + strconv.FormatInt(blocks*4096, 10), "--salt=" + salt,
		"--uuid=00000000-0000-0000-0000-000000000000", raw, raw}, Stdout: &vout})
	if err != nil {
		return fmt.Errorf("veritysetup: %w", err)
	}
	if err := os.WriteFile(filepath.Join(out, "verity.txt"), vout.Bytes(), 0o644); err != nil {
		return err
	}
	roothash, vsalt := parseVerity(vout.String())
	if roothash == "" || vsalt == "" {
		return errors.New("could not read veritysetup output")
	}

	kb, err := os.ReadFile(kernel)
	if err != nil {
		return err
	}
	if target != nil && fmt.Sprintf("%x", sha256.Sum256(kb)) != target.KernelSHA256 {
		return errors.New("kernel changed after the signed generation was verified")
	}
	if err := os.WriteFile(filepath.Join(out, "vmlinuz"), kb, 0o644); err != nil {
		return err
	}
	fields := ""
	if a := arch.Field(); a != "" {
		fields = fmt.Sprintf("  \"architecture\": \"%s\",\n", a)
	}
	if agentID == "" {
		agentID = b.agentIdentity()
	}
	if agentID != "" {
		fields += fmt.Sprintf("  \"agent_sha256\": \"%s\",\n", agentID)
	}
	if len(inventory) != 0 {
		sum := sha256.Sum256(inventory)
		fields += fmt.Sprintf("  \"inventory_sha256\": \"%x\",\n", sum)
	}
	if b.needs.Vault || b.needs.Scratch || len(b.needs.Sources) > 0 || b.needs.Login {
		needs, err := json.Marshal(b.needs)
		if err != nil {
			return err
		}
		fields += "  \"needs\": " + string(needs) + ",\n"
	}
	if b.programs != "" {
		fields += fmt.Sprintf("  \"programs\": \"%s\",\n", b.programs)
	}
	manifest := fmt.Sprintf(`{
  "version": 1,
  "tier": "native",
  "kernel": "vmlinuz",
  "root": "root.raw",
%s  "verity": { "data_blocks": %d, "root_hash": "%s", "salt": "%s" }
}
`, fields, blocks, roothash, vsalt)
	if err := os.WriteFile(filepath.Join(out, "manifest.json"), []byte(manifest), 0o644); err != nil {
		return err
	}
	if b.Sign == nil {
		return errors.New("no signer configured")
	}
	if err := b.Sign(out, name); err != nil {
		return fmt.Errorf("signing: %w", err)
	}
	imgRelease, err := signedRelease(out)
	if err != nil {
		return fmt.Errorf("signing: %w", err)
	}

	if !b.Install {
		b.Log.ok("built %s (root hash %s), not installed", out, roothash)
		return nil
	}
	b.Log.step("Installing atomically")
	// Keep the release artifact for diagnostics and build-only comparisons.
	if err := os.WriteFile(filepath.Join(out, "release"), []byte(strconv.FormatUint(imgRelease, 10)+"\n"), 0o644); err != nil {
		return err
	}
	if b.BeforePublish != nil {
		if err := b.BeforePublish(); err != nil {
			return err
		}
	}
	after := func(error) {}
	if b.Published != nil {
		after = b.Published(out, compressionOf(erofsFlags))
	}
	err = b.Publish(out, name)
	after(err)
	if err != nil {
		return err
	}
	b.Log.ok("installed %s release %d (root hash %s); older releases are %s", filepath.Join(instRoot, name), imgRelease, roothash, map[bool]string{true: "refused after its first start", false: "now refused"}[b.DeferMinRelease])
	return nil
}

// Publish installs the signed image in dir under name. Root receives the bytes
// of the four files from this process and verifies them before the exchange.
func (b *Builder) Publish(dir, name string) error {
	if err := b.checkHelper(); err != nil {
		return err
	}
	instRoot, minDir := b.InstallDir, b.MinReleaseDir
	if instRoot == "" {
		instRoot = "/var/lib/scuro/images"
	}
	if minDir == "" {
		minDir = "/var/lib/scuro/min-release"
	}
	// A source checkout was built before, so its matching helper publishes the
	// image rather than an older installed one. A build in a state directory
	// uses the installed helper that the caller named.
	argv := []string{b.helper(b.Root), "publish-image", "-name", name, "-images", instRoot, "-min-release", minDir}
	if b.DeferMinRelease {
		argv = append(argv, "-defer-min-release")
	}
	if b.Replaces != "" {
		argv = append(argv, "-replaces", b.Replaces, "-publisher", b.Publisher)
	}
	if err := runStream(b.Run, Cmd{Argv: argv, Sudo: true}, func(w io.Writer) error { return streamNativeBundle(dir, w) }); err != nil {
		return fmt.Errorf("image publication: %w", err)
	}
	return nil
}

// signedRelease reads the release number the signer put in dir/manifest.json.
func signedRelease(dir string) (uint64, error) {
	data, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil {
		return 0, err
	}
	var m struct {
		Release uint64 `json:"release"`
	}
	if err := json.Unmarshal(data, &m); err != nil {
		return 0, fmt.Errorf("manifest.json: %w", err)
	}
	if m.Release == 0 {
		return 0, errors.New("manifest.json has no release number after signing")
	}
	return m.Release, nil
}

func veritySalt(name, raw string) (string, error) {
	f, err := os.Open(raw)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	h.Write([]byte(name))
	h.Write([]byte{0})
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func parseVerity(out string) (rootHash, salt string) {
	for _, l := range strings.Split(out, "\n") {
		f := strings.Fields(l)
		if len(f) >= 3 && f[0] == "Root" && f[1] == "hash:" {
			rootHash = f[2]
		}
		if len(f) >= 2 && f[0] == "Salt:" {
			salt = f[1]
		}
	}
	return
}

// withRepos adds components to a list unless already present.
func withRepos(have []string, want ...string) []string {
	out := append([]string(nil), have...)
	for _, w := range want {
		found := false
		for _, h := range out {
			found = found || h == w
		}
		if !found {
			out = append(out, w)
		}
	}
	return out
}

// downloadGzip downloads url, trying again a few times, and unpacks it.
func (b *Builder) downloadGzip(url string) ([]byte, error) {
	gz, err := b.download(url)
	if err != nil {
		return nil, err
	}
	zr, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", url, err)
	}
	defer zr.Close()
	data, err := readUpTo(zr, maxIndex)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", url, err)
	}
	return data, nil
}

// download fetches url, trying again a few times. A failure is reported as
// a failed download, never as a missing package.
func (b *Builder) download(url string) ([]byte, error) {
	sleep := b.Sleep
	if sleep == nil {
		sleep = time.Sleep
	}
	var err error
	for _, wait := range []time.Duration{2, 4, 8, 16, 32, 0} {
		var data []byte
		if data, err = b.fetch(url); err == nil {
			return data, nil
		}
		if !mayWorkLater(err) {
			return nil, fmt.Errorf("could not download %s: %w", url, err)
		}
		if wait == 0 {
			break
		}
		b.Log.warn("download failed (%v), trying again in %ds: %s", err, int(wait), url)
		sleep(wait * time.Second)
	}
	return nil, fmt.Errorf("could not download %s (%v). The server may be down, so try again later", url, err)
}

// httpStatus is a reply other than 200 OK.
type httpStatus int

func (h httpStatus) Error() string { return fmt.Sprintf("HTTP %d", int(h)) }

// nvidiaModules lists the guest modules an image with this spec carries.
func nvidiaModules(s *Spec) []string {
	return []string{"nvidia", "nvidia-uvm"}
}
