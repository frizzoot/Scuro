package imagebuild

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"scuro/internal/packageinventory"
	"scuro/internal/systemlist"
)

func digestHex(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }

// makeTarball is a small stand-in for debootstrap --make-tarball output.
func makeTarball(t *testing.T, extra map[string]string) []byte {
	idx := fmt.Sprintf(`Package: base-files
Version: 13.8
Architecture: amd64
Filename: pool/main/b/base-files/base-files_13.8_amd64.deb
Size: 5
SHA256: %s

Package: ca-certificates
Version: 20250419
Architecture: all
Filename: pool/main/c/ca-certificates/ca-certificates_20250419_all.deb
Size: 3
SHA256: %s

Package: busybox-static
Version: 1:1.37.0-6
Architecture: amd64
Source: busybox (1:1.37.0-5)
Filename: pool/main/b/busybox/busybox-static_1.37.0-6_amd64.deb
Size: 7
SHA256: %s
`, digestHex("files"), digestHex("cas"), digestHex("busybox"))
	files := map[string]string{
		"debootstrap/debpaths":        "base-files /var/cache/apt/archives/base-files_13.8_amd64.deb\nca-certificates /var/cache/apt/archives/ca-certificates_20250419_all.deb\n",
		"debootstrap/suite":           "trixie\n",
		"debootstrap/debootstrap.log": "built at 12:00 on host x\n",
		"var/lib/apt/lists/snapshot.debian.org_archive_debian_20261101T000000Z_dists_trixie_main_binary-amd64_Packages": idx,
		"var/cache/apt/archives/ca-certificates_20250419_all.deb":                                                       "cas",
		"var/cache/apt/archives/base-files_13.8_amd64.deb":                                                              "files",
	}
	for k, v := range extra {
		files[k] = v
	}
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	tw := tar.NewWriter(zw)
	tw.WriteHeader(&tar.Header{Name: "./debootstrap/", Typeflag: tar.TypeDir, Mode: 0o755, Uid: 0})
	for name, body := range files {
		tw.WriteHeader(&tar.Header{Name: "./" + name, Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(body)), Uname: "root"})
		tw.Write([]byte(body))
	}
	tw.Close()
	zw.Close()
	return b.Bytes()
}

func TestReadSystemTarball(t *testing.T) {
	sources := []string{"https://deb.debian.org/debian", "https://snapshot.debian.org/archive/debian/20261101T000000Z"}
	l, err := ReadSystemTarball(bytes.NewReader(makeTarball(t, nil)), "amd64", sources, "trixie", map[string]bool{"ca-certificates": true})
	if err != nil {
		t.Fatal(err)
	}
	if l.Config.Lists != "snapshot.debian.org_archive_debian_20261101T000000Z_dists_trixie_main_binary-amd64_Packages" || l.Config.Suite != "trixie" {
		t.Fatalf("config %+v", l.Config)
	}
	if len(l.Plan) != 2 || string(l.Debs["ca-certificates"]) != "cas" || l.Debs["base-files"] != nil {
		t.Fatalf("plan %+v debs %v", l.Plan, l.Debs)
	}
	if strings.Contains(string(l.Packages), "busybox") || !strings.Contains(string(l.Packages), "Package: base-files") {
		t.Fatalf("list packages:\n%s", l.Packages)
	}
	if _, ok := l.Index["busybox-static"]; !ok {
		t.Fatal("full index lost")
	}
	data, err := bootstrapInventory(l, []string{"ca-certificates", "busybox-static"})
	if err != nil {
		t.Fatal(err)
	}
	inventory, err := packageinventory.Decode(data)
	if err != nil {
		t.Fatal(err)
	}
	if inventory.Coverage != packageinventory.BootstrapCoverage || inventory.Codename != "trixie" ||
		len(inventory.Packages) != 2 ||
		inventory.Packages[0].Name != "busybox-static" || inventory.Packages[0].SourceVersion != "1:1.37.0-5" ||
		inventory.Packages[1].Name != "ca-certificates" || inventory.Packages[1].Architecture != "all" {
		t.Fatalf("unexpected bootstrap inventory: %s", data)
	}
	// The seed is debootstrap's directory only, without the log, and the same
	// for the same input.
	if strings.Contains(string(l.Seed), "built at") {
		t.Fatal("log kept in the seed")
	}
	if _, err := systemlist.SeedPaths(bytes.NewReader(l.Seed)); err != nil {
		t.Fatal(err)
	}
	l2, _ := ReadSystemTarball(bytes.NewReader(makeTarball(t, nil)), "amd64", sources, "trixie", nil)
	if !bytes.Equal(l.Seed, l2.Seed) {
		// map order differs between the two tarballs; entries must still match
		p1, _ := systemlist.SeedPaths(bytes.NewReader(l.Seed))
		p2, _ := systemlist.SeedPaths(bytes.NewReader(l2.Seed))
		if fmt.Sprint(p1) != fmt.Sprint(p2) {
			t.Fatal("seed differs")
		}
	}
	if _, err := ReadSystemTarball(bytes.NewReader(makeTarball(t, nil)), "amd64", sources, "forky", nil); err == nil {
		t.Fatal("tarball for another suite accepted")
	}
	if _, err := ReadSystemTarball(bytes.NewReader(makeTarball(t, nil)), "amd64", []string{"http://deb.debian.org/debian"}, "trixie", nil); err == nil {
		t.Fatal("plain http source accepted")
	}
}

func TestDebianInstallerHasVolumeMountpoints(t *testing.T) {
	root, kernel := newTree(t)
	conf := filepath.Join(root, MkosiDir)
	if err := os.MkdirAll(conf, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(conf, "mkosi.conf"), []byte("Release=trixie\nSnapshot=20261101T000000Z\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	b := &Builder{Root: root, Run: runnerFunc(func(c Cmd) error {
		if c.Argv[0] == "debootstrap" {
			if c.Argv[1] == "--print-debs" {
				return errors.New("no network") // the build goes on without it
			}
			tarball := strings.TrimPrefix(c.Argv[1], "--make-tarball=")
			return os.WriteFile(tarball, makeTarball(t, nil), 0o644)
		}
		return nil
	})}
	err := b.buildSystem(&Resolved{Spec: Spec{Name: "debian",
		Release: "trixie", System: &SystemSpec{}}, Kernel: kernel})
	// The archive fixture deliberately omits the formatting tools. Reaching
	// that lookup means buildSystem has already staged the installer root.
	if err == nil || !strings.Contains(err.Error(), "e2fsprogs") {
		t.Fatalf("expected to reach filesystem-tools lookup, got %v", err)
	}
	for _, name := range []string{"data", "models", "driver"} {
		st, err := os.Lstat(filepath.Join(root, "build", "system", "debian", "rootfs", name))
		if err != nil || !st.IsDir() {
			t.Errorf("installer mountpoint /%s is missing or not a directory: %v", name, err)
		}
	}
}

func TestReadSystemTarballWithRealOutput(t *testing.T) {
	p := os.Getenv("SCURO_TEST_DEBOOTSTRAP_TARBALL")
	suite := os.Getenv("SCURO_TEST_DEBOOTSTRAP_SUITE")
	if p == "" || suite == "" {
		t.Skip("set SCURO_TEST_DEBOOTSTRAP_TARBALL and SCURO_TEST_DEBOOTSTRAP_SUITE")
	}
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	l, err := ReadSystemTarball(f, runtime.GOARCH, []string{"https://archive.example/debian"}, suite, map[string]bool{"ca-certificates": true})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("%d packages, list %d bytes, seed %d bytes, lists %s", len(l.Plan), len(l.Packages), len(l.Seed), l.Config.Lists)
	if l.Debs["ca-certificates"] == nil {
		t.Fatal("no ca-certificates deb")
	}
}

func arMember(name, body string) string {
	s := fmt.Sprintf("%-16s%-12s%-6s%-6s%-8s%-10d`\n", name, "0", "0", "0", "100644", len(body)) + body
	if len(body)%2 == 1 {
		s += "\n"
	}
	return s
}

func TestDebData(t *testing.T) {
	deb := "!<arch>\n" + arMember("debian-binary", "2.0\n") + arMember("control.tar.xz", "ctl") + arMember("data.tar.xz", "DATA")
	data, comp, err := DebData([]byte(deb))
	if err != nil || string(data) != "DATA" || comp != ".xz" {
		t.Fatalf("%q %q %v", data, comp, err)
	}
	for _, bad := range []string{"not a deb", "!<arch>\n" + arMember("control.tar.xz", "x"), "!<arch>\n" + "data.tar.xz     0           0     0     100644  999999    `\n"} {
		if _, _, err := DebData([]byte(bad)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestBusyboxLinks(t *testing.T) {
	got := BusyboxLinks("bin/ar\nbin/sh\nusr/bin/xzcat\nsbin/mknod\nusr/bin/dpkg-deb\nusr/bin/dpkg\nbin/busybox\n/etc/x\n../x\nusr/libexec/a/b\nbin/sh\n")
	want := "usr/bin/ar usr/bin/sh usr/bin/xzcat usr/sbin/mknod"
	if strings.Join(got, " ") != want {
		t.Fatalf("got %v", got)
	}
}

func TestValidateSystemSpec(t *testing.T) {
	good := Spec{Name: "debian", Kernel: "cpu", Workload: "images/debian/workload.json", System: &SystemSpec{Packages: []string{"openssh-server", "sudo"}}}
	if err := good.Validate(); err != nil {
		t.Fatal(err)
	}
	for name, mod := range map[string]func(*Spec){
		"no workload":    func(s *Spec) { s.Workload = "" },
		"image packages": func(s *Spec) { s.Packages = []string{"vim"} },
		"trees":          func(s *Spec) { s.Trees = []string{"x"} },
		"nvidia":         func(s *Spec) { s.NVIDIA = "580" },
		"pinned version": func(s *Spec) { s.System.Packages = []string{"sudo=1.9"} },
	} {
		s := good
		sys := *good.System
		s.System = &sys
		mod(&s)
		if err := s.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// TestStageInstallerEndToEnd builds an installer root from real packages and
// runs debootstrap's first stage in it, the way the agent does on a machine's
// first start: only busybox's tools, the packages already in place. It needs
// root; SCURO_TEST_INSTALLER_DEBS names a directory holding busybox-static,
// debootstrap and ca-certificates .debs, SCURO_TEST_INSTALLER_SEED a seed.tar,
// SCURO_TEST_INSTALLER_POOL a directory of the system's .debs (xz) and
// SCURO_TEST_INSTALLER_SUITE the suite.
func TestStageInstallerEndToEnd(t *testing.T) {
	debs, seed, pool, suite := os.Getenv("SCURO_TEST_INSTALLER_DEBS"), os.Getenv("SCURO_TEST_INSTALLER_SEED"), os.Getenv("SCURO_TEST_INSTALLER_POOL"), os.Getenv("SCURO_TEST_INSTALLER_SUITE")
	if debs == "" || os.Geteuid() != 0 {
		t.Skip("set SCURO_TEST_INSTALLER_* and run as root")
	}
	b := &Builder{Run: ExecRunner{}}
	work := t.TempDir()
	stage := work + "/rootfs"
	for _, d := range []string{"usr/bin", "usr/sbin", "usr/share", "etc/ssl/certs", "root", "proc", "dev", "tmp", "vault"} {
		os.MkdirAll(stage+"/"+d, 0o755)
	}
	for _, l := range [][2]string{{"bin", "usr/bin"}, {"sbin", "usr/sbin"}, {"lib", "usr/lib"}} {
		os.Symlink(l[1], stage+"/"+l[0])
	}
	read := func(glob string) []byte {
		m, _ := filepath.Glob(filepath.Join(debs, glob))
		if len(m) != 1 {
			t.Fatalf("%s: %v", glob, m)
		}
		data, err := os.ReadFile(m[0])
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	for name, glob := range map[string]string{"busybox-static": "busybox-static_*.deb", "debootstrap": "debootstrap_*.deb"} {
		if err := b.extractDeb(read(glob), work+"/"+name); err != nil {
			t.Fatal(err)
		}
	}
	if err := b.stageBusybox(work+"/busybox-static", stage); err != nil {
		t.Fatal(err)
	}
	copyFile(work+"/debootstrap/usr/sbin/debootstrap", stage+"/usr/sbin/debootstrap", 0o755)
	b.Run.Run(Cmd{Argv: []string{"cp", "-R", work + "/debootstrap/usr/share/debootstrap", stage + "/usr/share/"}})
	os.WriteFile(stage+"/usr/share/debootstrap/pkgdetails", []byte("#!/bin/sh\nexit 1\n"), 0o755)
	if err := b.stageCABundle(read("ca-certificates_*.deb"), work+"/ca", stage); err != nil {
		t.Fatal(err)
	}
	layout := debianLayouts[runtime.GOARCH]
	if layout.loader == "usr/lib64" {
		os.Symlink("usr/lib64", stage+"/lib64")
		os.MkdirAll(stage+"/usr/lib64", 0o755)
	}
	for _, g := range []string{"e2fsprogs_*.deb", "libc6_*.deb", "libext2fs2t64_*.deb", "libcom-err2_*.deb", "libblkid1_*.deb", "libuuid1_*.deb", "libss2_*.deb", "libgcc-s1_*.deb"} {
		if err := b.extractDeb(read(g), work+"/mkfs"); err != nil {
			t.Fatal(err)
		}
	}
	if err := stageMkfs(work+"/mkfs", stage, layout); err != nil {
		t.Fatal(err)
	}
	img := stage + "/tmp/disk.img"
	os.WriteFile(img, nil, 0o600)
	os.Truncate(img, 64<<20)
	if err := b.Run.Run(Cmd{Argv: []string{"chroot", stage, "/usr/sbin/mkfs.ext4", "-q", "-F", "-E", "root_owner=0:0", "/tmp/disk.img"}}); err != nil {
		t.Fatalf("mkfs.ext4 in the installer: %v", err)
	}
	if fi, err := os.Stat(stage + "/etc/ssl/certs/ca-certificates.crt"); err != nil || fi.Size() < 10000 {
		t.Fatalf("CA bundle: %v", err)
	}
	copyFile(seed, stage+"/seed.tar", 0o644)
	os.MkdirAll(stage+"/vault/var/cache/apt/archives", 0o755)
	if err := b.Run.Run(Cmd{Argv: []string{"sh", "-c", "cp " + pool + "/*.deb " + stage + "/vault/var/cache/apt/archives/"}}); err != nil {
		t.Fatal(err)
	}
	cmd := Cmd{Argv: []string{"env", "-i", "PATH=/usr/sbin:/usr/bin:/sbin:/bin", "HOME=/root", "LC_ALL=C", "chroot", stage,
		"/usr/sbin/debootstrap", "--foreign", "--arch=" + runtime.GOARCH, "--variant=minbase", "--unpack-tarball=/seed.tar", suite, "/vault"}}
	if err := b.Run.Run(cmd); err != nil {
		log, _ := os.ReadFile(stage + "/vault/debootstrap/debootstrap.log")
		t.Fatalf("first stage: %v\n%s", err, log)
	}
	for _, p := range []string{"vault/usr/bin/dpkg", "vault/debootstrap/debootstrap", "vault/usr/share/base-passwd/passwd.master"} {
		if _, err := os.Stat(stage + "/" + p); err != nil {
			t.Errorf("%s: %v", p, err)
		}
	}
}

// Debian's index lists some packages once per version; the seed's file names
// say which one debootstrap took.
func TestReadSystemTarballDuplicateVersions(t *testing.T) {
	idx := fmt.Sprintf(`Package: base-files
Version: 13.7
Filename: pool/main/b/base-files/base-files_13.7_amd64.deb
Size: 5
SHA256: %[1]s

Package: base-files
Version: 13.8
Filename: pool/main/b/base-files/base-files_13.8_amd64.deb
Size: 5
SHA256: %[1]s

Package: base-files
Version: 13.10
Filename: pool/main/b/base-files/base-files_13.10_amd64.deb
Size: 5
SHA256: %[1]s
`, digestHex("files"))
	extra := map[string]string{
		"var/lib/apt/lists/snapshot.debian.org_archive_debian_20261101T000000Z_dists_trixie_main_binary-amd64_Packages": idx,
		"debootstrap/debpaths": "base-files /var/cache/apt/archives/base-files_13.8_amd64.deb\n",
	}
	sources := []string{"https://deb.debian.org/debian"}
	l, err := ReadSystemTarball(bytes.NewReader(makeTarball(t, extra)), "amd64", sources, "trixie", nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(l.Plan) != 1 || l.Plan[0].Version != "13.8" {
		t.Fatalf("plan %+v", l.Plan)
	}
	if n := strings.Count(string(l.Packages), "Package: base-files"); n != 1 || !strings.Contains(string(l.Packages), "Version: 13.8") {
		t.Fatalf("list packages:\n%s", l.Packages)
	}
}
