package systemlist

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"
)

func TestParseConfig(t *testing.T) {
	good := `{"suite":"trixie","variant":"minbase","arch":"amd64","sources":["https://deb.debian.org/debian","https://snapshot.debian.org/archive/debian/20261117T000000Z"],"lists":"deb.debian.org_debian_dists_trixie_main_binary-amd64_Packages"}`
	if _, err := ParseConfig([]byte(good)); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{
		strings.Replace(good, "https://deb", "http://deb", 1),
		strings.Replace(good, `"lists":"deb`, `"lists":"../deb`, 1),
		strings.Replace(good, `"trixie"`, `"Trixie;"`, 1),
		strings.Replace(good, `"arch"`, `"extra":1,"arch"`, 1),
		strings.Replace(good, `["https://deb.debian.org/debian","https://snapshot.debian.org/archive/debian/20261117T000000Z"]`, `[]`, 1),
		strings.Replace(good, "https://deb.debian.org/debian", "https://user@deb.debian.org/debian", 1),
	} {
		if _, err := ParseConfig([]byte(bad)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

const testPackages = `Package: base-files
Version: 13.8
Description: Debian base system miscellaneous files
 This package contains the basic filesystem hierarchy.
Filename: pool/main/b/base-files/base-files_13.8_amd64.deb
Size: 5
SHA256: %s

Package: login
Version: 1:4.17.4-2
Filename: pool/main/s/shadow/login_4.17.4-2_amd64.deb
Size: 6
SHA256: %s

Package: unrelated
Version: 1
Filename: pool/main/u/unrelated/unrelated_1_all.deb
Size: 1
SHA256: 0000000000000000000000000000000000000000000000000000000000000000
`

func sum(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }

func seedTar(t *testing.T, files map[string]string) []byte {
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	tw.WriteHeader(&tar.Header{Name: "debootstrap/", Typeflag: tar.TypeDir, Mode: 0o755})
	for name, body := range files {
		if err := tw.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(body))}); err != nil {
			t.Fatal(err)
		}
		tw.Write([]byte(body))
	}
	tw.Close()
	return b.Bytes()
}

func testPlan(t *testing.T) []Package {
	idx, err := ParsePackages(strings.NewReader(fmt.Sprintf(testPackages, sum("files"), sum("login!"))))
	if err != nil {
		t.Fatal(err)
	}
	if idx["login"].Version != "1:4.17.4-2" || idx["base-files"].Size != 5 || len(idx) != 3 {
		t.Fatalf("index %+v", idx)
	}
	paths, err := SeedPaths(bytes.NewReader(seedTar(t, map[string]string{
		"debootstrap/debpaths": "base-files /var/cache/apt/archives/base-files_13.8_amd64.deb\nlogin /var/cache/apt/archives/login_1%3a4.17.4-2_amd64.deb\n",
		"debootstrap/suite":    "trixie\n",
	})))
	if err != nil {
		t.Fatal(err)
	}
	plan, err := Plan(paths, idx)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan) != 2 || plan[0].Name != "base-files" || plan[1].Dest != "/var/cache/apt/archives/login_1%3a4.17.4-2_amd64.deb" {
		t.Fatalf("plan %+v", plan)
	}
	return plan
}

func TestPlan(t *testing.T) {
	testPlan(t)
	idx, _ := ParsePackages(strings.NewReader(fmt.Sprintf(testPackages, sum("files"), sum("login!"))))
	for name, paths := range map[string]map[string]string{
		"missing from Packages": {"apt": "/var/cache/apt/archives/apt_1_amd64.deb"},
		"outside the cache":     {"login": "/etc/login.deb"},
		"climbing out":          {"login": "/var/cache/apt/archives/../../../etc/x.deb"},
		"empty":                 {},
	} {
		if _, err := Plan(paths, idx); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	bad := idx["login"]
	bad.Filename = "pool/../../etc/passwd.deb"
	idx["login"] = bad
	if _, err := Plan(map[string]string{"login": "/var/cache/apt/archives/login.deb"}, idx); err == nil {
		t.Error("archive path with .. accepted")
	}
	if _, err := ParsePackages(strings.NewReader("Package: a\n\nPackage: a\n")); err == nil {
		t.Error("a package listed twice was accepted")
	}
}

func TestSeedPathsRefusesOtherFiles(t *testing.T) {
	for _, name := range []string{"etc/passwd", "../debootstrap/debpaths", "debootstrapx/debpaths"} {
		seed := seedTar(t, map[string]string{"debootstrap/debpaths": "a /var/cache/apt/archives/a.deb\n", name: "x"})
		if _, err := SeedPaths(bytes.NewReader(seed)); err == nil {
			t.Errorf("seed with %s accepted", name)
		}
	}
	if _, err := SeedPaths(bytes.NewReader(seedTar(t, map[string]string{"debootstrap/suite": "x"}))); err == nil {
		t.Error("seed without debpaths accepted")
	}
	const line = "a /var/cache/apt/archives/a.deb\n"
	for name, seed := range map[string][]byte{
		"a package listed twice":  seedTar(t, map[string]string{"debootstrap/debpaths": line + "a /var/cache/apt/archives/b.deb\n"}),
		"debpaths over the limit": seedTar(t, map[string]string{"debootstrap/debpaths": line + strings.Repeat("\n", MaxFile)}),
		"two debpaths":            seedTar(t, map[string]string{"debootstrap/debpaths": line, "./debootstrap/debpaths": line}),
	} {
		if _, err := SeedPaths(bytes.NewReader(seed)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestFilterPackages(t *testing.T) {
	idx := []byte(fmt.Sprintf(testPackages, sum("files"), sum("login!")))
	got, err := FilterPackages(idx, map[string]string{"login": "1:4.17.4-2", "base-files": "13.8"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(got), "unrelated") || !strings.Contains(string(got), "Description: Debian base system") {
		t.Fatalf("filtered:\n%s", got)
	}
	back, err := ParsePackages(bytes.NewReader(got))
	if err != nil || len(back) != 2 {
		t.Fatalf("%v %v", back, err)
	}
	if _, err := FilterPackages(idx, map[string]string{"apt": "1"}); err == nil {
		t.Fatal("missing package accepted")
	}
}

const dupPackages = `Package: linux-doc
Version: 6.12.1-1
Filename: pool/main/l/linux/linux-doc_6.12.1-1_all.deb
Size: 5
SHA256: %[1]s

Package: linux-doc
Version: 6.12.2-1
Filename: pool/main/l/linux/linux-doc_6.12.2-1_all.deb
Size: 6
SHA256: %[1]s

Package: login
Version: 1:4.17.4-2
Filename: pool/main/s/shadow/login_4.17.4-2_amd64.deb
Size: 6
SHA256: %[1]s
`

func TestDuplicateVersions(t *testing.T) {
	idx := []byte(fmt.Sprintf(dupPackages, sum("x")))
	if _, err := ParsePackages(bytes.NewReader(idx)); err == nil {
		t.Fatal("strict parse accepted a duplicate")
	}
	all, err := ParseAll(bytes.NewReader(idx))
	if err != nil || len(all["linux-doc"]) != 2 {
		t.Fatalf("%v %v", all, err)
	}
	paths := map[string]string{
		"linux-doc": "/var/cache/apt/archives/linux-doc_6.12.1-1_all.deb",
		"login":     "/var/cache/apt/archives/login_1%3a4.17.4-2_amd64.deb",
	}
	got, err := Pick(paths, all)
	if err != nil || got["linux-doc"].Version != "6.12.1-1" || got["login"].Version != "1:4.17.4-2" {
		t.Fatalf("%v %v", got, err)
	}
	if _, err := Pick(map[string]string{"linux-doc": "/var/cache/apt/archives/linux-doc_9_all.deb"}, all); err == nil {
		t.Fatal("missing version accepted")
	}
	sub, err := FilterPackages(idx, map[string]string{"linux-doc": "6.12.1-1", "login": "1:4.17.4-2"})
	if err != nil {
		t.Fatal(err)
	}
	back, err := ParsePackages(bytes.NewReader(sub))
	if err != nil || len(back) != 2 || back["linux-doc"].Version != "6.12.1-1" {
		t.Fatalf("%v %v", back, err)
	}
}

func TestConfigEncodeRoundTrip(t *testing.T) {
	c := &Config{Suite: "trixie", Variant: "minbase", Arch: "amd64", Sources: []string{"https://deb.debian.org/debian"}, Lists: "deb.debian.org_debian_dists_trixie_main_binary-amd64_Packages"}
	b, err := c.Encode()
	if err != nil {
		t.Fatal(err)
	}
	back, err := ParseConfig(b)
	if err != nil || back.Lists != c.Lists {
		t.Fatalf("%+v %v", back, err)
	}
}

func TestClosure(t *testing.T) {
	idx, err := ParsePackages(strings.NewReader(`Package: e2fsprogs
Pre-Depends: libc6 (>= 2.38), libext2fs2t64 (= 1.47)
Depends: logsave | busybox

Package: libext2fs2t64
Depends: libc6:any (>= 2.38)

Package: libc6
Depends: libgcc-s1

Package: libgcc-s1
Depends: libc6

Package: logsave
`))
	if err != nil {
		t.Fatal(err)
	}
	got, err := Closure(idx, "e2fsprogs")
	if err != nil || strings.Join(got, " ") != "e2fsprogs libc6 libext2fs2t64 libgcc-s1 logsave" {
		t.Fatalf("%v %v", got, err)
	}
	if _, err := Closure(idx, "e2fsprogs", "missing"); err == nil {
		t.Fatal("missing package accepted")
	}
}

func TestMirror(t *testing.T) {
	c := &Config{Suite: "trixie", Variant: "minbase", Arch: "amd64",
		Sources: []string{"https://deb.debian.org/debian", "https://snapshot.debian.org/archive/debian/20261115T000000Z"},
		Lists:   "snapshot.debian.org_archive_debian_20261115T000000Z_dists_trixie_main_binary-amd64_Packages"}
	if m, err := c.Mirror(); err != nil || m != c.Sources[1] {
		t.Fatalf("%q %v", m, err)
	}
	c.Lists = "other.example_dists_trixie_main_binary-amd64_Packages"
	if _, err := c.Mirror(); err == nil {
		t.Fatal("a list from no source accepted")
	}
}
