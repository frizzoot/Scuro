package kernelstore

import (
	"archive/tar"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/json"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"scuro/internal/imagesig"
)

func testStore(t *testing.T) (*Store, *imagesig.PrivateKey) {
	t.Helper()
	root := t.TempDir()
	keys := filepath.Join(root, "keys")
	os.Mkdir(keys, 0755)
	pub, private, err := imagesig.Generate()
	if err != nil {
		t.Fatal(err)
	}
	key, err := imagesig.ParsePrivate(private)
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(keys, "publisher.pub"), pub, 0644)
	return &Store{Dir: filepath.Join(root, "kernels"), KeysDir: keys, arch: amd64}, key
}

func TestProductionStoreRefusesUnprivilegedPublisherTrust(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("requires unprivileged test owner")
	}
	s, _ := testStore(t)
	if _, err := New(s.Dir, s.KeysDir).Keys(); err == nil {
		t.Fatal("production store trusted an unprivileged publisher directory")
	}
}

func buildFixture(t *testing.T, kind, version, extra string) (string, string, string) {
	t.Helper()
	dir := t.TempDir()
	kernel := filepath.Join(dir, "vmlinuz")
	config := filepath.Join(dir, "config")
	data := make([]byte, 4096)
	copy(data[0x202:], "HdrS")
	binary.LittleEndian.PutUint16(data[0x20e:], 0x100)
	copy(data[0x300:], version+" (test)\x00")
	copy(data[0x380:], extra)
	os.WriteFile(kernel, data, 0644)
	cfg := `CONFIG_LOCALVERSION="-scuro-` + kind + `"` + "\nCONFIG_DM_VERITY=y\nCONFIG_EROFS_FS=y\nCONFIG_BLK_DEV_DM=y\nCONFIG_DM_CRYPT=y\nCONFIG_CPU_MITIGATIONS=y\n"
	if kind == "cpu" {
		cfg += "# CONFIG_MODULES is not set\nCONFIG_XFS_FS=y\nCONFIG_BTRFS_FS=y\nCONFIG_PARTITION_ADVANCED=y\nCONFIG_MSDOS_PARTITION=y\nCONFIG_EFI_PARTITION=y\n"
	} else {
		cfg += "CONFIG_MODULES=y\nCONFIG_MODULE_SIG=y\nCONFIG_MODULE_SIG_FORCE=y\n"
	}
	os.WriteFile(config, []byte(cfg), 0644)
	cert := ""
	if kind == "gpu" {
		secret, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test module key"}, NotBefore: time.Unix(1, 0), NotAfter: time.Unix(2000000000, 0), KeyUsage: x509.KeyUsageDigitalSignature}
		der, err := x509.CreateCertificate(rand.Reader, template, template, &secret.PublicKey, secret)
		if err != nil {
			t.Fatal(err)
		}
		cert = filepath.Join(dir, "module-signing.x509")
		os.WriteFile(cert, der, 0644)
	}
	return kernel, config, cert
}

func bundle(t *testing.T, key *imagesig.PrivateKey, kind string, release uint64, extra string) []byte {
	t.Helper()
	kernel, config, cert := buildFixture(t, kind, "6.18.63-scuro-"+kind, extra)
	var out bytes.Buffer
	if err := Pack(&out, kind, kernel, config, cert, release, key); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func TestInstallRetainsGenerationsAndFloors(t *testing.T) {
	s, key := testStore(t)
	one := bundle(t, key, "cpu", 1, "")
	two := bundle(t, key, "cpu", 2, "changed build")
	first, err := s.Install("cpu", bytes.NewReader(one))
	if err != nil {
		t.Fatal(err)
	}
	second, err := s.Install("cpu", bytes.NewReader(two))
	if err != nil {
		t.Fatal(err)
	}
	if first.Path == second.Path {
		t.Fatal("generation reused")
	}
	if _, err := os.Stat(first.Path); err != nil {
		t.Fatal("old kernel removed")
	}
	current, err := s.Current("cpu")
	if err != nil || current.Digest != second.Digest {
		t.Fatalf("current=%+v err=%v", current, err)
	}
	retained, err := s.Retained("cpu", first.KernelSHA256)
	if err != nil || retained.Path != first.Path {
		t.Fatalf("retained=%+v err=%v", retained, err)
	}
	if _, err := s.Install("cpu", bytes.NewReader(one)); err == nil {
		t.Fatal("rollback accepted")
	}
	if _, err := s.Install("cpu", bytes.NewReader(two)); err != nil {
		t.Fatal("exact retry failed", err)
	}
	conflict := bundle(t, key, "cpu", 2, "different kernel at same release")
	if _, err := s.Install("cpu", bytes.NewReader(conflict)); err == nil {
		t.Fatal("release identity overwritten")
	}
	current, _ = s.Current("cpu")
	if current.Digest != second.Digest {
		t.Fatal("failed install changed selection")
	}
}

func TestInterruptedRetentionNeverPromotesOrLowersFloor(t *testing.T) {
	s, key := testStore(t)
	one := bundle(t, key, "cpu", 1, "")
	two := bundle(t, key, "cpu", 2, "next")
	if _, err := s.Install("cpu", bytes.NewReader(one)); err != nil {
		t.Fatal(err)
	}
	stage := t.TempDir()
	if err := Unpack(bytes.NewReader(two), stage); err != nil {
		t.Fatal(err)
	}
	keys, _ := s.Keys()
	next, err := Verify(stage, "cpu", keys)
	if err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(s.Dir, "cpu/generations", next.Digest)
	if err := os.Rename(stage, target); err != nil {
		t.Fatal(err)
	} // crash before selection publication
	old, err := s.Current("cpu")
	if err != nil || old.Release != 1 {
		t.Fatal("retained candidate promoted itself", err)
	}
	if _, err := s.Install("cpu", bytes.NewReader(one)); err == nil {
		t.Fatal("retained release floor lost")
	}
	recovered, err := s.Install("cpu", bytes.NewReader(two))
	if err != nil || recovered.Release != 2 {
		t.Fatal("explicit retry failed", err)
	}
	if _, err := os.Stat(old.Path); err != nil {
		t.Fatal("old generation not retained")
	}
}

func TestRevocationTamperScopeAndDomainSeparation(t *testing.T) {
	s, key := testStore(t)
	data := bundle(t, key, "cpu", 1, "")
	info, err := s.Install("cpu", bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	manifest, err := os.ReadFile(filepath.Join(filepath.Dir(info.Path), "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	keys, _ := s.Keys()
	if _, err := imagesig.Verify(keys, "cpu", manifest, imagesig.SignKernel(key, "cpu", manifest)); err == nil {
		t.Fatal("kernel signature authorized an image")
	}
	if _, err := imagesig.VerifyKernel(keys, "cpu", manifest, imagesig.Sign(key, "cpu", manifest)); err == nil {
		t.Fatal("image signature authorized a kernel")
	}
	scoped := keys
	scoped[0].Scope = []string{"gpu"}
	if _, err := Verify(filepath.Dir(info.Path), "cpu", scoped); err == nil {
		t.Fatal("out-of-scope publisher accepted")
	}
	if _, err := s.Install("gpu", bytes.NewReader(data)); err == nil {
		t.Fatal("CPU bundle accepted as GPU")
	}
	file, err := os.OpenFile(info.Path, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	file.WriteAt([]byte("tamper"), 900)
	file.Close()
	if _, err := s.Current("cpu"); err == nil {
		t.Fatal("tampered kernel reported trusted")
	}
	if _, err := s.Retained("cpu", info.KernelSHA256); err == nil {
		t.Fatal("tampered retained kernel reported trusted")
	}
	os.Remove(filepath.Join(s.KeysDir, "publisher.pub"))
	if _, err := s.Current("cpu"); err == nil {
		t.Fatal("removed publisher still trusted")
	}
	if _, err := s.Retained("cpu", info.KernelSHA256); err == nil {
		t.Fatal("retained kernel accepted without a trusted publisher")
	}
}

func TestRejectUnsafeArchiveWithoutChangingCurrent(t *testing.T) {
	s, key := testStore(t)
	good := bundle(t, key, "cpu", 1, "")
	info, err := s.Install("cpu", bytes.NewReader(good))
	if err != nil {
		t.Fatal(err)
	}
	var link bytes.Buffer
	tw := tar.NewWriter(&link)
	tw.WriteHeader(&tar.Header{Name: "vmlinuz", Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd"})
	tw.Close()
	var huge bytes.Buffer
	tw = tar.NewWriter(&huge)
	tw.WriteHeader(&tar.Header{Name: "vmlinuz", Typeflag: tar.TypeReg, Size: maxKernel + 1})
	tw.Close()
	for _, bad := range [][]byte{good[:len(good)/2], append(bytes.Clone(good), []byte("extra")...), link.Bytes(), huge.Bytes()} {
		if _, err := s.Install("cpu", bytes.NewReader(bad)); err == nil {
			t.Fatal("bad archive accepted")
		}
		current, err := s.Current("cpu")
		if err != nil || current.Digest != info.Digest {
			t.Fatal("bad archive changed selection", err)
		}
	}
}

func TestGPUCertificateAndConfigurationBoundToRelease(t *testing.T) {
	s, key := testStore(t)
	info, err := s.Install("gpu", bytes.NewReader(bundle(t, key, "gpu", 1, "")))
	if err != nil {
		t.Fatal(err)
	}
	if info.ModuleCertSHA256 == "" {
		t.Fatal("missing public certificate identity")
	}
	path := filepath.Join(filepath.Dir(info.Path), "module-signing.x509")
	os.WriteFile(path, []byte("not a certificate"), 0644)
	if _, err := s.Current("gpu"); err == nil {
		t.Fatal("certificate tamper accepted")
	}
	kernel, config, cert := buildFixture(t, "gpu", "6.18.63-scuro-gpu", "")
	os.WriteFile(cert, []byte("-----BEGIN PRIVATE KEY-----"), 0600)
	if err := Pack(io.Discard, "gpu", kernel, config, cert, 2, key); err == nil {
		t.Fatal("private signing material packaged")
	}
	cfg, _ := os.ReadFile(config)
	os.WriteFile(config, bytes.ReplaceAll(cfg, []byte("CONFIG_MODULE_SIG_FORCE=y"), []byte("CONFIG_MODULE_SIG_FORCE=n")), 0644)
	if err := Pack(io.Discard, "gpu", kernel, config, "", 3, key); err == nil {
		t.Fatal("unsigned module configuration accepted")
	}
}

func TestUnsafeKeysAndSelectionRefuse(t *testing.T) {
	s, key := testStore(t)
	data := bundle(t, key, "cpu", 1, "")
	if _, err := s.Install("cpu", bytes.NewReader(data)); err != nil {
		t.Fatal(err)
	}
	os.Chmod(filepath.Join(s.KeysDir, "publisher.pub"), 0666)
	if _, err := s.Current("cpu"); err == nil {
		t.Fatal("writable publisher accepted")
	}
	os.Chmod(filepath.Join(s.KeysDir, "publisher.pub"), 0644)
	path := filepath.Join(s.Dir, "cpu/current.json")
	os.Remove(path)
	os.Symlink("/etc/passwd", path)
	if _, err := s.Current("cpu"); err == nil {
		t.Fatal("selector symlink accepted")
	}
	if _, err := s.Install("cpu", bytes.NewReader(data)); err == nil {
		t.Fatal("selector uncertainty overwritten")
	}
}

func TestConcurrentInstallationNeverRollsBack(t *testing.T) {
	s, key := testStore(t)
	if _, err := s.Install("cpu", bytes.NewReader(bundle(t, key, "cpu", 1, ""))); err != nil {
		t.Fatal(err)
	}
	second := bundle(t, key, "cpu", 2, "two")
	third := bundle(t, key, "cpu", 3, "three")
	var wg sync.WaitGroup
	for _, data := range [][]byte{second, third} {
		wg.Add(1)
		go func(data []byte) { defer wg.Done(); s.Install("cpu", bytes.NewReader(data)) }(data)
	}
	wg.Wait()
	current, err := s.Current("cpu")
	if err != nil || current.Release != 3 {
		t.Fatalf("current=%+v err=%v", current, err)
	}
}

func TestPreviewDoesNotMutateStoreAndInstallRevalidates(t *testing.T) {
	s, key := testStore(t)
	one, two, three := bundle(t, key, "cpu", 1, "one"), bundle(t, key, "cpu", 2, "two"), bundle(t, key, "cpu", 3, "three")
	plan, err := s.Preview("cpu", bytes.NewReader(one))
	if err != nil || plan.Action != "install" || plan.Kernel.Release != 1 || plan.Kernel.Path != "" {
		t.Fatalf("plan=%+v err=%v", plan, err)
	}
	if _, err := os.Lstat(s.Dir); !os.IsNotExist(err) {
		t.Fatal("preview created the store", err)
	}
	first, err := s.Install("cpu", bytes.NewReader(one))
	if err != nil {
		t.Fatal(err)
	}
	selected := filepath.Join(s.Dir, "cpu/current.json")
	before, _ := os.ReadFile(selected)
	plan, err = s.Preview("cpu", bytes.NewReader(two))
	if err != nil || plan.Action != "update" || plan.PreviousRelease != 1 || plan.ReleaseFloor != 1 || plan.PreviousVersion != first.Version {
		t.Fatalf("plan=%+v err=%v", plan, err)
	}
	after, _ := os.ReadFile(selected)
	entries, _ := os.ReadDir(filepath.Join(s.Dir, "cpu/generations"))
	if !bytes.Equal(before, after) || len(entries) != 1 {
		t.Fatal("preview changed selection or generations")
	}
	if _, err := s.Install("cpu", bytes.NewReader(three)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Install("cpu", bytes.NewReader(two)); err == nil {
		t.Fatal("stale preview bypassed the current release floor")
	}
	if _, err := s.Preview("cpu", bytes.NewReader(two)); err == nil {
		t.Fatal("preview accepted rollback")
	}
	plan, err = s.Preview("cpu", bytes.NewReader(three))
	if err != nil || plan.Action != "unchanged" {
		t.Fatalf("plan=%+v err=%v", plan, err)
	}
	os.WriteFile(filepath.Join(s.KeysDir, "publisher.pub"), nil, 0644)
	if _, err := s.Install("cpu", bytes.NewReader(three)); err == nil {
		t.Fatal("stale preview bypassed key revocation")
	}
}

func TestPreviewReportsAnUnverifiablePreviousSelection(t *testing.T) {
	s, key := testStore(t)
	first, err := s.Install("cpu", bytes.NewReader(bundle(t, key, "cpu", 1, "one")))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(first.Path, []byte("damaged previous payload"), 0644); err != nil {
		t.Fatal(err)
	}
	plan, err := s.Preview("cpu", bytes.NewReader(bundle(t, key, "cpu", 2, "two")))
	if err != nil || plan.PreviousError == "" || plan.PreviousVersion != "" || plan.ReleaseFloor != 1 {
		t.Fatalf("plan=%+v err=%v", plan, err)
	}
	if _, err := s.Preview("cpu", bytes.NewReader(bundle(t, key, "cpu", 1, "one"))); err == nil {
		t.Fatal("exact retry hid damage")
	}
}

func TestUnknownManifestFieldsAndMissingHardeningRefuse(t *testing.T) {
	s, key := testStore(t)
	data := bundle(t, key, "cpu", 1, "")
	dir := t.TempDir()
	Unpack(bytes.NewReader(data), dir)
	raw, _ := os.ReadFile(filepath.Join(dir, "manifest.json"))
	var m map[string]any
	json.Unmarshal(raw, &m)
	m["unknown"] = true
	raw, _ = json.Marshal(m)
	os.WriteFile(filepath.Join(dir, "manifest.json"), raw, 0644)
	os.WriteFile(filepath.Join(dir, "manifest.sig"), imagesig.SignKernel(key, "cpu", raw), 0644)
	keys, _ := s.Keys()
	if _, err := Verify(dir, "cpu", keys); err == nil {
		t.Fatal("unknown field accepted")
	}
	kernel, config, cert := buildFixture(t, "cpu", "6.18.63-scuro-cpu", "")
	cfg, _ := os.ReadFile(config)
	os.WriteFile(config, []byte(strings.Replace(string(cfg), "CONFIG_XFS_FS=y", "CONFIG_XFS_FS=n", 1)), 0644)
	if err := Pack(io.Discard, "cpu", kernel, config, cert, 2, key); err == nil {
		t.Fatal("incomplete CPU profile accepted")
	}
	os.WriteFile(config, []byte(strings.Replace(string(cfg), "CONFIG_CPU_MITIGATIONS=y", "# CONFIG_CPU_MITIGATIONS is not set", 1)), 0644)
	if err := Pack(io.Discard, "cpu", kernel, config, cert, 2, key); err == nil || !strings.Contains(err.Error(), "CONFIG_CPU_MITIGATIONS") {
		t.Fatalf("a kernel without protections against processor flaws: %v", err)
	}
	// The place of the option in the file does not count.
	rest := strings.Replace(string(cfg), "CONFIG_CPU_MITIGATIONS=y\n", "", 1)
	for _, moved := range []string{"CONFIG_CPU_MITIGATIONS=y\n" + rest, rest + "CONFIG_CPU_MITIGATIONS=y"} {
		os.WriteFile(config, []byte(moved), 0644)
		if err := Pack(io.Discard, "cpu", kernel, config, cert, 2, key); err != nil {
			t.Fatal(err)
		}
	}
}

func TestNextReleaseFollowsTheSelectionPerKind(t *testing.T) {
	s, key := testStore(t)
	if n, err := s.NextRelease("cpu"); err != nil || n != 1 {
		t.Fatalf("empty store: %d %v", n, err)
	}
	if _, err := s.Install("cpu", bytes.NewReader(bundle(t, key, "cpu", 4, ""))); err != nil {
		t.Fatal(err)
	}
	if n, err := s.NextRelease("cpu"); err != nil || n != 5 {
		t.Fatalf("after release 4: %d %v", n, err)
	}
	if n, err := s.NextRelease("gpu"); err != nil || n != 1 {
		t.Fatalf("gpu is counted on its own: %d %v", n, err)
	}
	if _, err := s.NextRelease("amd"); err == nil {
		t.Fatal("unknown kind accepted")
	}
}

// A key file in an old format names itself, so root can move it.
func TestOldFormatKeyNamesItsFile(t *testing.T) {
	s, _ := testStore(t)
	bad := filepath.Join(s.KeysDir, "old.pub")
	if err := os.WriteFile(bad, []byte("scuro-image-pubkey abc\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := s.Keys()
	if err == nil || !strings.Contains(err.Error(), bad) || !strings.Contains(err.Error(), "pubkey-v2") {
		t.Fatalf("err = %v", err)
	}
}

func TestEROFSCompressionFromSignedConfig(t *testing.T) {
	s, key := testStore(t)
	kernel, config, _ := buildFixture(t, "cpu", "6.18.63-scuro-cpu", "")
	cfg, err := os.ReadFile(config)
	if err != nil {
		t.Fatal(err)
	}
	if got := erofsZip(cfg); len(got) != 0 {
		t.Fatalf("old config: %v", got)
	}
	if got := programs("amd64", cfg); len(got) != 0 {
		t.Fatalf("old config: %v", got)
	}
	cfg = append(cfg, "CONFIG_EROFS_FS_ZIP=y\nCONFIG_LZ4_DECOMPRESS=y\nCONFIG_EROFS_FS_ZIP_ZSTD=y\nCONFIG_ZSTD_DECOMPRESS=y\nCONFIG_BINFMT_MISC=y\n"...)
	if err := os.WriteFile(config, cfg, 0o644); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := Pack(&out, "cpu", kernel, config, "", 1, key); err != nil {
		t.Fatal(err)
	}
	info, err := s.Install("cpu", &out)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(info.EROFSZip, ","); got != "lz4,zstd" {
		t.Fatalf("signed capabilities: %s", got)
	}
	if !info.Runs("arm64") || !info.Runs("") || info.Runs("riscv64") {
		t.Fatalf("programs of other processors: %v", info.Programs)
	}
	if got := programs("arm64", cfg); len(got) != 0 {
		t.Fatalf("an ARM kernel: %v", got)
	}
	config = filepath.Join(filepath.Dir(info.Path), "config")
	if err := os.Chmod(config, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(config, cfg[:len(cfg)-1], 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Current("cpu"); err == nil || !strings.Contains(err.Error(), "config differs from signed release") {
		t.Fatalf("modified config: %v", err)
	}
}
