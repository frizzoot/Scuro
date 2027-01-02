package imagebuild

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"scuro/internal/arch"
	"scuro/internal/packageinventory"
	"scuro/internal/systemlist"
)

// An image with a "system" spec is built differently from the others. Its
// machines keep their system in their vault, so the image does not hold one:
// it holds the agent, busybox and debootstrap to unpack the system, the CA
// bundle to check the software sources with, and the system list (see
// internal/systemlist). debootstrap --make-tarball on the build host picks
// the packages and checks the archive's signature; the list keeps each
// package's size and SHA-256, and signing the image signs the list.

// Debian's archives: the live one, and the snapshot that keeps every version.
const (
	debianArchive  = "https://deb.debian.org/debian"
	debianSnapshot = "https://snapshot.debian.org/archive/debian/"
)

// debianLayout is where Debian's packages of one architecture keep the shared
// libraries and the dynamic loader.
type debianLayout struct {
	libs   string // directory below lib and usr/lib
	loader string // directory of the loader, which every program names
}

var debianLayouts = map[string]debianLayout{
	"amd64": {"x86_64-linux-gnu", "usr/lib64"},
	"arm64": {"aarch64-linux-gnu", "usr/lib"},
}

// systemBaseVariant is the debootstrap variant: the smallest system apt runs on.
const systemBaseVariant = "minbase"

// The installer's tools: busybox and debootstrap to unpack the system, and
// mke2fs (with what it needs to run) to make the vault a full ext4 with a
// journal, since it is the machine's root from then on.
var systemTools = []string{"busybox-static", "debootstrap"}

const mkfsPackage = "e2fsprogs"

// busybox applets left out, so debootstrap unpacks with ar and the system's
// own dpkg sets it up, never busybox's.
var skipApplets = map[string]bool{"dpkg": true, "dpkg-deb": true}

// SystemList is what the build writes into the image's system list, plus
// what it needs from the full index to build the installer.
type SystemList struct {
	Config   systemlist.Config
	Packages []byte // index entries of exactly the system's packages
	Seed     []byte // debootstrap/ from the tarball, without its log
	Plan     []systemlist.Package
	Index    map[string]systemlist.Package // the whole archive index
	Debs     map[string][]byte             // packages in the tarball, by name, for the installer
}

// ReadSystemTarball reads debootstrap --make-tarball output into a system
// list. debArch is the architecture of its packages, sources are the software sources machines will use; keep names the
// packages whose files the build needs (nil: all of them).
func ReadSystemTarball(r io.Reader, debArch string, sources []string, suite string, keep map[string]bool) (*SystemList, error) {
	zr, err := gzip.NewReader(r)
	if err != nil {
		return nil, fmt.Errorf("debootstrap tarball: %w", err)
	}
	tr := tar.NewReader(zr)
	var (
		seed   bytes.Buffer
		sw     = tar.NewWriter(&seed)
		lists  string
		index  []byte
		debs   = map[string][]byte{}
		epoch  = time.Unix(0, 0).UTC()
		suffix = "_dists_" + suite + "_main_binary-" + debArch + "_Packages"
	)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("debootstrap tarball: %w", err)
		}
		name := path.Clean(strings.TrimPrefix(h.Name, "./"))
		switch {
		case name == "debootstrap/debootstrap.log":
		case name == "debootstrap" || strings.HasPrefix(name, "debootstrap/"):
			if h.Typeflag != tar.TypeReg && h.Typeflag != tar.TypeDir {
				return nil, fmt.Errorf("debootstrap tarball: %s is not a file or directory", name)
			}
			body, err := systemlist.ReadAtMost(tr, systemlist.MaxFile)
			if err != nil {
				return nil, fmt.Errorf("debootstrap tarball: %s: %w", name, err)
			}
			// Fixed owners and times, so the same packages give the same seed.
			nh := &tar.Header{Name: name, Typeflag: h.Typeflag, Mode: h.Mode & 0o755, Size: int64(len(body)), ModTime: epoch, Format: tar.FormatPAX}
			if h.Typeflag == tar.TypeDir {
				nh.Name += "/"
				nh.Size = 0
			}
			if err := sw.WriteHeader(nh); err != nil {
				return nil, err
			}
			sw.Write(body)
		case strings.HasPrefix(name, "var/lib/apt/lists/") && strings.HasSuffix(name, suffix):
			if lists != "" {
				return nil, errors.New("debootstrap tarball: two package indexes for the suite")
			}
			lists = path.Base(name)
			if index, err = systemlist.ReadAtMost(tr, 256<<20); err != nil {
				return nil, fmt.Errorf("debootstrap tarball: %s: %w", name, err)
			}
		case strings.HasPrefix(name, strings.TrimPrefix(systemlist.DebCache, "/")) && strings.HasSuffix(name, ".deb"):
			pkg, _, _ := strings.Cut(path.Base(name), "_")
			if keep == nil || keep[pkg] {
				if debs[pkg], err = systemlist.ReadAtMost(tr, 128<<20); err != nil {
					return nil, fmt.Errorf("debootstrap tarball: %s: %w", name, err)
				}
			}
		}
	}
	if err := sw.Close(); err != nil {
		return nil, err
	}
	if seed.Len() > systemlist.MaxSeed { // the guest reads no more
		return nil, fmt.Errorf("debootstrap tarball: its files take %d bytes, the limit is %d", seed.Len(), systemlist.MaxSeed)
	}
	if lists == "" {
		return nil, fmt.Errorf("debootstrap tarball: no main package index for %s", suite)
	}
	paths, err := systemlist.SeedPaths(bytes.NewReader(seed.Bytes()))
	if err != nil {
		return nil, err
	}
	all, err := systemlist.ParseAll(bytes.NewReader(index))
	if err != nil {
		return nil, err
	}
	// The archive lists some packages once per version: the seed's file names
	// say which one debootstrap took, and any other package (the installer's
	// tools) takes the newest.
	chosen, err := systemlist.Pick(paths, all)
	if err != nil {
		return nil, err
	}
	full := map[string]systemlist.Package{}
	for name, vs := range all {
		full[name] = newest(vs)
	}
	for name, p := range chosen {
		full[name] = p
	}
	plan, err := systemlist.Plan(paths, full)
	if err != nil {
		return nil, err
	}
	names := map[string]string{}
	for _, p := range plan {
		names[p.Name] = p.Version
	}
	pkgs, err := systemlist.FilterPackages(index, names)
	if err != nil {
		return nil, err
	}
	l := &SystemList{
		Config:   systemlist.Config{Suite: suite, Variant: systemBaseVariant, Arch: debArch, Sources: sources, Lists: lists},
		Packages: pkgs, Seed: seed.Bytes(), Plan: plan, Index: full, Debs: debs,
	}
	return l, l.Config.Validate()
}

// DebData returns the data.tar member of a .deb and its compression suffix
// (".xz", ".zst", ".gz" or "").
func DebData(deb []byte) ([]byte, string, error) {
	const magic = "!<arch>\n"
	if !bytes.HasPrefix(deb, []byte(magic)) {
		return nil, "", errors.New("deb: not an ar archive")
	}
	rest := deb[len(magic):]
	for len(rest) >= 60 {
		hdr := rest[:60]
		name := strings.TrimRight(strings.TrimSpace(string(hdr[:16])), "/")
		var size int
		if _, err := fmt.Sscanf(strings.TrimSpace(string(hdr[48:58])), "%d", &size); err != nil || size < 0 || size > len(rest)-60 {
			return nil, "", errors.New("deb: bad member size")
		}
		body := rest[60 : 60+size]
		if strings.HasPrefix(name, "data.tar") {
			return body, strings.TrimPrefix(name, "data.tar"), nil
		}
		rest = rest[60+size:]
		if size%2 == 1 && len(rest) > 0 {
			rest = rest[1:]
		}
	}
	return nil, "", errors.New("deb: no data.tar member")
}

// systemDeb is a package from the debootstrap tarball, or downloaded, either
// way checked against the archive's signed index.
func (b *Builder) systemDeb(list *SystemList, mirrors []string, name string) ([]byte, error) {
	p, ok := list.Index[name]
	if !ok {
		return nil, fmt.Errorf("%s is not in Debian %s", name, list.Config.Suite)
	}
	if deb, ok := list.Debs[name]; ok {
		sum := sha256.Sum256(deb)
		if int64(len(deb)) == p.Size && hex.EncodeToString(sum[:]) == p.SHA256 {
			return deb, nil
		}
	}
	return b.fetchChecked(mirrors, p)
}

// stageMkfs copies mke2fs, its settings and the shared libraries it runs
// with from the unpacked packages in dir into the installer. Nothing else of
// those packages goes in.
func stageMkfs(dir, stage string, layout debianLayout) error {
	var mke2fs string
	for _, p := range []string{"usr/sbin/mke2fs", "sbin/mke2fs"} {
		if st, err := os.Stat(filepath.Join(dir, p)); err == nil && st.Mode().IsRegular() {
			mke2fs = filepath.Join(dir, p)
		}
	}
	if mke2fs == "" {
		return errors.New("e2fsprogs has no mke2fs")
	}
	if err := copyFile(mke2fs, filepath.Join(stage, "usr/sbin/mke2fs"), 0o755); err != nil {
		return err
	}
	link := filepath.Join(stage, "usr/sbin/mkfs.ext4")
	if err := os.Remove(link); err != nil && !os.IsNotExist(err) {
		return err
	}
	if err := os.Symlink("mke2fs", link); err != nil {
		return err
	}
	if err := copyFile(filepath.Join(dir, "etc/mke2fs.conf"), filepath.Join(stage, "etc/mke2fs.conf"), 0o644); err != nil {
		return err
	}
	found := false
	libs := "usr/lib/" + layout.libs
	for _, src := range [][2]string{{"lib/" + layout.libs, libs}, {libs, libs}, {strings.TrimPrefix(layout.loader, "usr/"), layout.loader}, {layout.loader, layout.loader}} {
		ents, err := os.ReadDir(filepath.Join(dir, src[0]))
		if err != nil {
			continue
		}
		dst := filepath.Join(stage, src[1])
		if err := os.MkdirAll(dst, 0o755); err != nil {
			return err
		}
		for _, e := range ents {
			if !strings.Contains(e.Name(), ".so") {
				continue
			}
			from, to := filepath.Join(dir, src[0], e.Name()), filepath.Join(dst, e.Name())
			switch {
			case e.Type()&os.ModeSymlink != 0:
				t, err := os.Readlink(from)
				if err != nil {
					return err
				}
				os.Remove(to)
				if err := os.Symlink(t, to); err != nil {
					return err
				}
			case e.Type().IsRegular():
				if err := copyFile(from, to, 0o755); err != nil {
					return err
				}
				found = found || strings.HasPrefix(e.Name(), "ld-linux")
			}
		}
	}
	if !found {
		return errors.New("e2fsprogs: no dynamic loader (ld-linux) among its libraries")
	}
	return nil
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// extractDeb unpacks a package's files into dir with the host's tar (or
// dpkg-deb, on a host that has one, which reads every compression).
func (b *Builder) extractDeb(deb []byte, dir string) error {
	if _, err := exec.LookPath("dpkg-deb"); err == nil {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
		f, err := os.CreateTemp("", "scuro-*.deb")
		if err != nil {
			return err
		}
		defer os.Remove(f.Name())
		_, werr := f.Write(deb)
		if cerr := f.Close(); werr == nil {
			werr = cerr
		}
		if werr != nil {
			return werr
		}
		return b.Run.Run(Cmd{Argv: []string{"dpkg-deb", "-x", f.Name(), dir}})
	}
	data, comp, err := DebData(deb)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	flag := map[string]string{"": "", ".gz": "z", ".xz": "J", ".zst": "--zstd"}[comp]
	argv := []string{"tar", "-x", "-C", dir, "--no-same-owner", "-f", "-"}
	switch {
	case flag == "--zstd":
		argv = append(argv, "--zstd")
	case flag != "":
		argv = append(argv, "-"+flag)
	}
	return b.Run.Run(Cmd{Argv: argv, Stdin: bytes.NewReader(data)})
}

// buildSystem builds an image for machines that keep their system in their
// vault.
func (b *Builder) buildSystem(r *Resolved) error {
	s := &r.Spec
	root := b.Root
	layout, ok := debianLayouts[arch.Host()]
	if !ok {
		return fmt.Errorf("Scuro has no Debian image for %s", arch.Host())
	}

	if err := b.PreparePrograms(); err != nil {
		return err
	}
	agentBin, err := os.ReadFile(filepath.Join(root, "bin", "scuro-agent"))
	if err != nil {
		return err
	}

	src, err := b.systemSource(s)
	if err != nil {
		return err
	}
	if !src.pinned {
		b.Log.warn("no pinned snapshot (set \"snapshot\" in the spec), so the system list is NOT reproducible and machines can only use %s", systemlist.SourceHost(debianArchive))
	}

	b.needs.Vault, b.needs.Sources = true, nil
	for _, a := range src.archives {
		if h := systemlist.SourceHost(a); h != "" && !slices.Contains(b.needs.Sources, h) {
			b.needs.Sources = append(b.needs.Sources, h)
		}
	}
	b.needs.Login = slices.Contains(s.System.Packages, "openssh-server")

	work := filepath.Join(root, "build", "system", s.Name)
	if err := b.sudo("rm", "-rf", work); err != nil {
		return err
	}
	if err := os.MkdirAll(work, 0o755); err != nil {
		return err
	}

	b.Log.step("Downloading the system's packages (Debian %s)", src.release)
	target := filepath.Join(work, "target")
	index, err := b.downloadSystem(src, s)
	if err == nil {
		// debootstrap checks this index against the signed Release file again
		// and leaves out a download.
		err = b.Run.Run(Cmd{Argv: []string{"cp", "-R", index, target}})
	}
	if err != nil {
		b.Log.warn("could not download the packages in advance, so debootstrap downloads them one by one: %v", err)
		if err := os.RemoveAll(target); err != nil {
			return err
		}
	}

	b.Log.step("Choosing the system's packages (debootstrap, Debian %s)", src.release)
	if err := os.MkdirAll(b.debDir(), 0o755); err != nil {
		return err
	}
	tarball := filepath.Join(work, "packages.tgz")
	argv := append([]string{"debootstrap", "--make-tarball=" + tarball, "--cache-dir=" + b.debDir()}, src.debootstrapArgs(s, target)...)
	if err := b.Run.Run(Cmd{Argv: argv, Sudo: true}); err != nil {
		return fmt.Errorf("debootstrap: %w (it needs the debootstrap and debian-archive-keyring packages on this machine)", err)
	}
	_ = b.sudo("rm", "-rf", target)
	tf, err := os.Open(tarball)
	if err != nil {
		return err
	}
	list, err := ReadSystemTarball(tf, src.arch, src.archives, src.release, nil)
	tf.Close()
	if err != nil {
		return err
	}
	var total int64
	for _, p := range list.Plan {
		total += p.Size
	}
	b.Log.note("%d packages, %d MiB to download on each machine's first start", len(list.Plan), (total+(1<<20)-1)>>20)

	b.Log.step("Adding the installer tools")
	stage := filepath.Join(work, "rootfs")
	// PID 1 attaches policy volumes while the installer is still the root.
	// Their mountpoints must already exist in this read-only image.
	for _, d := range []string{"usr/bin", "usr/sbin", "usr/lib/scuro", layout.loader, "usr/share", "etc/ssl/certs", "root",
		"proc", "sys", "dev", "run", "tmp", "scratch", "vault", "data", "models", "driver"} {
		if err := os.MkdirAll(filepath.Join(stage, d), 0o755); err != nil {
			return err
		}
	}
	for _, l := range [][2]string{{"bin", "usr/bin"}, {"sbin", "usr/sbin"}, {"lib", "usr/lib"}, {"lib64", "usr/lib64"}} {
		if l[0] == "lib64" && layout.loader != l[1] {
			continue // only x86-64 has it
		}
		if err := os.Symlink(l[1], filepath.Join(stage, l[0])); err != nil {
			return err
		}
	}
	mkfsPkgs, err := systemlist.Closure(list.Index, mkfsPackage)
	if err != nil {
		return err
	}
	inputs := append(slices.Clone(systemTools), mkfsPkgs...)
	for _, name := range inputs {
		deb, err := b.systemDeb(list, src.archives, name)
		if err != nil {
			return err
		}
		dir := filepath.Join(work, name)
		if contains(mkfsPkgs, name) {
			dir = filepath.Join(work, "mkfs")
		}
		if err := b.extractDeb(deb, dir); err != nil {
			return fmt.Errorf("unpacking %s: %w", name, err)
		}
	}
	if err := stageMkfs(filepath.Join(work, "mkfs"), stage, layout); err != nil {
		return err
	}
	if err := b.stageBusybox(filepath.Join(work, "busybox-static"), stage); err != nil {
		return err
	}
	ds := filepath.Join(work, "debootstrap")
	if err := copyFile(filepath.Join(ds, "usr/sbin/debootstrap"), filepath.Join(stage, "usr/sbin/debootstrap"), 0o755); err != nil {
		return err
	}
	if err := b.Run.Run(Cmd{Argv: []string{"cp", "-R", filepath.Join(ds, "usr/share/debootstrap"), filepath.Join(stage, "usr/share/")}}); err != nil {
		return err
	}
	// debootstrap wants perl or this helper even when it never calls it
	// (it does not when unpacking a tarball); the image has neither.
	stub := "#!/bin/sh\necho 'pkgdetails: not available in a Scuro installer' >&2\nexit 1\n"
	if err := writeStaged(filepath.Join(stage, "usr/share/debootstrap/pkgdetails"), []byte(stub), 0o755); err != nil {
		return err
	}
	ca, err := b.systemDeb(list, src.archives, "ca-certificates")
	if err != nil {
		return err
	}
	if err := b.stageCABundle(ca, filepath.Join(work, "ca-certificates"), stage); err != nil {
		return err
	}
	if err := writeStaged(filepath.Join(stage, "etc/passwd"), []byte("root:x:0:0:root:/root:/bin/sh\n"), 0o644); err != nil {
		return err
	}
	if err := writeStaged(filepath.Join(stage, "etc/group"), []byte("root:x:0:\n"), 0o644); err != nil {
		return err
	}

	b.Log.step("Adding the agent and the system list")
	if err := writeStaged(filepath.Join(stage, "usr/lib/scuro/agent"), agentBin, 0o755); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Join(stage, "etc/scuro"), 0o700); err != nil {
		return err
	}
	if err := copyFile(r.Workload, filepath.Join(stage, "etc/scuro/workload.json"), 0o644); err != nil {
		return err
	}
	sys := filepath.Join(stage, strings.TrimPrefix(systemlist.Dir, "/"))
	if err := os.MkdirAll(sys, 0o755); err != nil {
		return err
	}
	cfg, err := list.Config.Encode()
	if err != nil {
		return err
	}
	for name, data := range map[string][]byte{systemlist.ConfigFile: cfg, systemlist.PackagesFile: list.Packages, systemlist.SeedFile: list.Seed} {
		if err := writeStaged(filepath.Join(sys, name), data, 0o644); err != nil {
			return err
		}
	}
	if r.SystemTree != "" {
		tree := filepath.Join(sys, systemlist.TreeDir)
		// -p keeps the modes of the source, whatever the umask of the build is.
		if err := b.Run.Run(Cmd{Argv: []string{"cp", "-R", "-p", r.SystemTree, tree}}); err != nil {
			return err
		}
		if err := publicTreeModes(tree); err != nil {
			return err
		}
	}
	inventory, err := bootstrapInventory(list, append(inputs, "ca-certificates"))
	if err != nil {
		return fmt.Errorf("bootstrap package inventory: %w", err)
	}
	if err := writeStaged(filepath.Join(stage, packageinventory.Path), inventory, 0o644); err != nil {
		return err
	}
	return b.assembleInto(stage, s.Name, r.Kernel, inventory, "", "", r.kernelInfo)
}

// publicTreeFiles are the files of Scuro's Debian tree that each user of the machine
// needs: programs, and settings of programs that run as that user.
var publicTreeFiles = map[string]os.FileMode{
	"etc/profile.d/scuro.sh":             0o644,
	"etc/ssh/ssh_config.d/50-scuro.conf": 0o644,
	"usr/libexec/scuro-ssh-proxy":        0o755,
	"usr/sbin/halt":                      0o755,
	"usr/sbin/poweroff":                  0o755,
	"usr/sbin/reboot":                    0o755,
	"usr/sbin/shutdown":                  0o755,
}

// publicTreeModes sets the modes of these files and of the directories that lead to them. A
// checkout that was made with a private umask has them for its owner only. Everything else
// keeps its mode, because the tree of another image can have private files anywhere.
func publicTreeModes(tree string) error {
	for name, mode := range publicTreeFiles {
		file := filepath.Join(tree, filepath.FromSlash(name))
		var dirs []string
		for dir := filepath.Dir(file); len(dir) >= len(tree); dir = filepath.Dir(dir) {
			dirs = append(dirs, dir)
		}
		if ok, err := plainPath(file, dirs); err != nil {
			return err
		} else if !ok {
			continue
		}
		for _, dir := range dirs {
			if err := os.Chmod(dir, 0o755); err != nil {
				return err
			}
		}
		if err := os.Chmod(file, mode); err != nil {
			return err
		}
	}
	return nil
}

// plainPath reports whether file is a regular file and each of dirs a real directory. A
// change of a mode follows a link, which can lead out of the tree.
func plainPath(file string, dirs []string) (bool, error) {
	for _, dir := range slices.Backward(dirs) {
		st, err := os.Lstat(dir)
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		if err != nil || !st.IsDir() {
			return false, err
		}
	}
	st, err := os.Lstat(file)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return err == nil && st.Mode().IsRegular(), err
}

func bootstrapInventory(list *SystemList, inputs []string) ([]byte, error) {
	names := slices.Clone(inputs)
	sort.Strings(names)
	inv := &packageinventory.Inventory{Schema: 1, Manager: "dpkg", Distribution: "debian",
		Release: "unknown", Codename: list.Config.Suite, Coverage: packageinventory.BootstrapCoverage,
		Unmanaged: "unknown"}
	for _, name := range slices.Compact(names) {
		selected := list.Index[name]
		p, err := packageinventory.DebianPackage(selected.Name, selected.Version, selected.Architecture,
			selected.Source, selected.Origin)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		inv.Packages = append(inv.Packages, p)
	}
	return packageinventory.Encode(inv)
}

// stageBusybox puts busybox in the installer and links its applets, except
// the ones debootstrap must not use.
func (b *Builder) stageBusybox(dir, stage string) error {
	bin := ""
	for _, p := range []string{"usr/bin/busybox", "bin/busybox"} {
		if _, err := os.Stat(filepath.Join(dir, p)); err == nil {
			bin = filepath.Join(dir, p)
			break
		}
	}
	if bin == "" {
		return errors.New("busybox-static has no busybox program")
	}
	if err := copyFile(bin, filepath.Join(stage, "usr/bin/busybox"), 0o755); err != nil {
		return err
	}
	// The static program runs on the build host to say which applets it has.
	// The host has the architecture of the image, or runs its programs through
	// binfmt_misc, as for a release (tools/release/arch.sh).
	var out bytes.Buffer
	if err := b.Run.Run(Cmd{Argv: []string{bin, "--list-full"}, Stdout: &out, Quiet: true}); err != nil {
		return fmt.Errorf("busybox --list-full: %w", err)
	}
	for _, link := range BusyboxLinks(out.String()) {
		dst := filepath.Join(stage, link)
		if _, err := os.Lstat(dst); err == nil {
			continue
		}
		if err := os.Symlink("/usr/bin/busybox", dst); err != nil {
			return err
		}
	}
	return nil
}

// BusyboxLinks turns `busybox --list-full` into the links a merged-/usr
// tree gets: bin/x and sbin/x go under usr/.
func BusyboxLinks(list string) []string {
	seen := map[string]bool{}
	var out []string
	sc := bufio.NewScanner(strings.NewReader(list))
	for sc.Scan() {
		p := path.Clean(strings.TrimSpace(sc.Text()))
		if p == "." || strings.HasPrefix(p, "/") || strings.HasPrefix(p, "..") || skipApplets[path.Base(p)] || path.Base(p) == "busybox" {
			continue
		}
		if strings.HasPrefix(p, "bin/") || strings.HasPrefix(p, "sbin/") {
			p = "usr/" + p
		}
		if (strings.HasPrefix(p, "usr/bin/") || strings.HasPrefix(p, "usr/sbin/")) && strings.Count(p, "/") == 2 && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	sort.Strings(out)
	return out
}

// stageCABundle writes the installer's CA bundle from Debian's
// ca-certificates package, the same certificates the system will trust.
func (b *Builder) stageCABundle(deb []byte, dir, stage string) error {
	if deb == nil {
		return errors.New("ca-certificates is not in the debootstrap tarball")
	}
	if err := b.extractDeb(deb, dir); err != nil {
		return fmt.Errorf("unpacking ca-certificates: %w", err)
	}
	certs, err := filepath.Glob(filepath.Join(dir, "usr/share/ca-certificates/mozilla/*.crt"))
	if err != nil || len(certs) == 0 {
		return errors.New("ca-certificates holds no certificates")
	}
	sort.Strings(certs)
	var bundle bytes.Buffer
	for _, c := range certs {
		data, err := os.ReadFile(c)
		if err != nil {
			return err
		}
		bundle.Write(bytes.TrimSpace(data))
		bundle.WriteByte('\n')
	}
	return writeStaged(filepath.Join(stage, "etc/ssl/certs/ca-certificates.crt"), bundle.Bytes(), 0o644)
}

func copyFile(src, dst string, mode os.FileMode) error {
	data, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	return writeStaged(dst, data, mode)
}

// writeStaged writes a fresh file into the staged root.
func writeStaged(dst string, data []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	// Never write through a link already there: in a staged root an
	// absolute link points at the build host.
	if err := os.Remove(dst); err != nil && !os.IsNotExist(err) {
		return err
	}
	if err := os.WriteFile(dst, data, mode); err != nil {
		return err
	}
	return os.Chmod(dst, mode)
}
