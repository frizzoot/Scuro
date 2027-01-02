package helper

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"scuro/internal/helperipc"
	"scuro/internal/imagesig"
	"scuro/internal/policy"
	"scuro/internal/strictjson"
	"scuro/internal/vm"
)

const diskContent = "not really a disk, but 4096 bytes would be too long to type"

func diskSum() string {
	s := sha256.Sum256([]byte(diskContent))
	return hex.EncodeToString(s[:])
}

func diskManifest(mutate func(string) string) string {
	m := fmt.Sprintf(`{"version":3,"release":1,"tier":"fullvm","boot":"disk",
 "disk":{"file":"disk.raw","size":%d,"sha256":"%s","firmware":"bios","bus":"virtio","agent":"none"}}`, len(diskContent), diskSum())
	if mutate != nil {
		m = mutate(m)
	}
	return m
}

// writeDiskImage installs a signed test disk image called name.
func writeDiskImage(t *testing.T, imagesDir, name, manifest string) {
	t.Helper()
	img := filepath.Join(imagesDir, name)
	os.MkdirAll(img, 0o755)
	os.Chmod(imagesDir, 0o755)
	os.WriteFile(filepath.Join(img, "manifest.json"), []byte(manifest), 0o644)
	os.WriteFile(filepath.Join(img, "manifest.sig"), imagesig.Sign(testKey.priv, name, []byte(manifest)), 0o644)
	os.WriteFile(filepath.Join(img, "disk.raw"), []byte(diskContent), 0o644)
}

func TestRepairDiskTemplatePermissionsWithoutPublisher(t *testing.T) {
	root := filepath.Join(t.TempDir(), "images")
	dir := filepath.Join(root, "imported")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{DiskFile, "manifest.json"} {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte("fixture"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := repairDiskTemplatePermissions(root, false); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]os.FileMode{DiskFile: 0o600, "manifest.json": 0o644} {
		st, err := os.Stat(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if got := st.Mode().Perm(); got != want {
			t.Errorf("%s mode = %04o, want %04o", name, got, want)
		}
	}
}

func TestLoadDiskImage(t *testing.T) {
	keys := []imagesig.PublicKey{testKey.pub}
	dir := t.TempDir()
	writeDiskImage(t, dir, "vm", diskManifest(nil))
	img, err := LoadImage(dir, "vm", false, keys)
	if err != nil {
		t.Fatal(err)
	}
	if img.Disk == nil || img.Tier != policy.TierFullVM || img.Release != 1 || img.Kernel != "" || img.Root != "" {
		t.Fatalf("got %+v", img)
	}
	if img.Disk.Digest() != "sha256:"+diskSum() || img.Disk.Firmware != "bios" || img.Disk.Bus != "virtio" {
		t.Errorf("disk %+v", img.Disk)
	}

	for name, mutate := range map[string]func(string) string{
		"wrong size":       func(m string) string { return strings.Replace(m, fmt.Sprint(len(diskContent)), "999", 1) },
		"bad hash":         func(m string) string { return strings.Replace(m, diskSum(), "zz", 1) },
		"unknown agent":    func(m string) string { return strings.Replace(m, `"agent":"none"`, `"agent":"maybe"`, 1) },
		"unknown firmware": func(m string) string { return strings.Replace(m, `"bios"`, `"coreboot"`, 1) },
		"unknown bus":      func(m string) string { return strings.Replace(m, `"virtio"`, `"floppy"`, 1) },
		"version 2":        func(m string) string { return strings.Replace(m, `"version":3`, `"version":2`, 1) },
		"version 4":        func(m string) string { return strings.Replace(m, `"version":3`, `"version":4`, 1) },
		"native tier":      func(m string) string { return strings.Replace(m, `"fullvm"`, `"native"`, 1) },
		"other file":       func(m string) string { return strings.Replace(m, `"disk.raw"`, `"../etc/passwd"`, 1) },
		"kernel too":       func(m string) string { return strings.Replace(m, `"boot"`, `"kernel":"vmlinuz","boot"`, 1) },
		"verity too": func(m string) string {
			return strings.Replace(m, `"boot"`, `"verity":{"data_blocks":1,"root_hash":"aa","salt":"-"},"boot"`, 1)
		},
		"disk without boot": func(m string) string { return strings.Replace(m, `"boot":"disk",`, ``, 1) },
		"no release":        func(m string) string { return strings.Replace(m, `"release":1,`, ``, 1) },
		"unknown field":     func(m string) string { return strings.Replace(m, `"boot"`, `"extra":1,"boot"`, 1) },
	} {
		d := t.TempDir()
		writeDiskImage(t, d, "vm", diskManifest(mutate))
		if _, err := LoadImage(d, "vm", false, keys); err == nil || strictjson.IsNewer(err) != (name == "unknown field" || name == "version 4") {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A disk file that is not the signed size, or is group-writable, or a symlink.
	d := t.TempDir()
	writeDiskImage(t, d, "vm", diskManifest(nil))
	os.WriteFile(filepath.Join(d, "vm", "disk.raw"), []byte("short"), 0o644)
	if _, err := LoadImage(d, "vm", false, keys); err == nil {
		t.Error("truncated disk accepted")
	}
	d = t.TempDir()
	writeDiskImage(t, d, "vm", diskManifest(nil))
	os.Chmod(filepath.Join(d, "vm", "disk.raw"), 0o664)
	if _, err := LoadImage(d, "vm", false, keys); err == nil {
		t.Error("group-writable disk accepted")
	}
	d = t.TempDir()
	writeDiskImage(t, d, "vm", diskManifest(nil))
	os.Remove(filepath.Join(d, "vm", "disk.raw"))
	os.Symlink("/etc/passwd", filepath.Join(d, "vm", "disk.raw"))
	if _, err := LoadImage(d, "vm", false, keys); err == nil {
		t.Error("symlinked disk accepted")
	}
}

func TestLoadDiskImageWithAgent(t *testing.T) {
	dir := t.TempDir()
	writeDiskImage(t, dir, "vm", diskManifest(func(m string) string { return strings.Replace(m, `"agent":"none"`, `"agent":"installed"`, 1) }))
	img, err := LoadImage(dir, "vm", false, []imagesig.PublicKey{testKey.pub})
	if err != nil || img.Disk.Agent != AgentInstalled {
		t.Fatalf("%v %+v", err, img)
	}
	// With the agent in the guest, the channel can be required; without it, it cannot.
	p, err := policy.Parse([]byte(`{"version":1,"name":"vm","image":{"min_tier":"fullvm","digests":["sha256:` + diskSum() + `"]},
 "resources":{"vcpus":1,"memory_mib":2048},"gpu":{"mode":"none"},"network":{"secure_channel":"required","end_to_end":"required"}}`))
	if err != nil {
		t.Fatal(err)
	}
	if err := checkDiskPolicy(p, img.Disk); err != nil {
		t.Errorf("agent installed: %v", err)
	}
	if err := checkDiskPolicy(p, &DiskImage{SHA256: diskSum(), Agent: AgentNone}); err == nil {
		t.Error("required channel accepted without an agent")
	}
}

func TestAgentSettings(t *testing.T) {
	got := agentSettings("KEY123", true)
	for _, want := range []string{"scuro.imported=on\n", "scuro.trust=KEY123\n", "scuro.e2e=on\n"} {
		if !strings.Contains(got, want) {
			t.Errorf("settings lack %q:\n%s", want, got)
		}
	}
	if got := agentSettings("", false); strings.Contains(got, "trust") || strings.Contains(got, "e2e") || !strings.Contains(got, "scuro.imported=on") {
		t.Errorf("minimal settings:\n%s", got)
	}
	path := filepath.Join(t.TempDir(), "agent.conf")
	if err := writeAgentSettings(path, got, os.Getuid()); err != nil {
		t.Fatal(err)
	}
	if err := writeAgentSettings(path, got, os.Getuid()); err == nil {
		t.Error("existing settings file overwritten")
	}
	if b, _ := os.ReadFile(path); string(b) != got {
		t.Errorf("file holds %q", b)
	}
}

func TestVerifyDisk(t *testing.T) {
	s := testServer(t)
	dir := t.TempDir()
	writeDiskImage(t, dir, "vm", diskManifest(nil))
	img, err := LoadImage(dir, "vm", false, []imagesig.PublicKey{testKey.pub})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.verifyDisk(img.Disk); err != nil {
		t.Fatal(err)
	}
	if len(s.diskOK) != 1 {
		t.Error("a verified disk is not remembered")
	}
	// Same length, other content: caught once the file changes.
	other := []byte(strings.Replace(diskContent, "not", "NOT", 1))
	os.WriteFile(img.Disk.Path, other, 0o644)
	if err := s.verifyDisk(img.Disk); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Errorf("changed disk: %v", err)
	}
}

func TestCheckDiskPolicy(t *testing.T) {
	d := &DiskImage{SHA256: diskSum(), Agent: AgentNone}
	mk := func(extra string) *policy.Policy {
		p, err := policy.Parse([]byte(`{"version":1,"name":"vm","image":{"min_tier":"fullvm","digests":["sha256:` + diskSum() + `"]},
 "resources":{"vcpus":1,"memory_mib":2048` + extra + `},"gpu":{"mode":"none"},"network":{}}`))
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	if err := checkDiskPolicy(mk(""), d); err != nil {
		t.Errorf("plain policy: %v", err)
	}
	for name, extra := range map[string]string{"scratch": `,"scratch_mib":64`, "vault": `,"vault_mib":64`} {
		if err := checkDiskPolicy(mk(extra), d); err == nil || !strings.Contains(err.Error(), "cannot give") {
			t.Errorf("%s: %v", name, err)
		}
	}
	other := &DiskImage{SHA256: strings.Repeat("0", 64), Agent: AgentNone}
	if err := checkDiskPolicy(mk(""), other); err == nil || !strings.Contains(err.Error(), "does not allow this image") {
		t.Errorf("digest: %v", err)
	}
	gpu := func(wipe string) *policy.Policy {
		p, err := policy.Parse([]byte(`{"version":1,"name":"vm","image":{"min_tier":"fullvm","digests":["sha256:` + diskSum() + `"]},
 "resources":{"vcpus":1,"memory_mib":2048},"gpu":{"mode":"vfio","devices":["0000:01:00.0"]` + wipe + `},"network":{}}`))
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	if err := checkDiskPolicy(gpu(""), d); err == nil || !strings.Contains(err.Error(), "vram_wipe") {
		t.Errorf("gpu without the wipe opt-out: %v", err)
	}
	if err := checkDiskPolicy(gpu(`,"vram_wipe":"off_insecure"`), d); err != nil {
		t.Errorf("gpu with the opt-out: %v", err)
	}
	sec, err := policy.Parse([]byte(`{"version":1,"name":"vm","image":{"min_tier":"fullvm","digests":["sha256:` + diskSum() + `"]},
 "resources":{"vcpus":1,"memory_mib":2048},"gpu":{"mode":"none"},"network":{"secure_channel":"required"}}`))
	if err != nil {
		t.Fatal(err)
	}
	if err := checkDiskPolicy(sec, d); err == nil {
		t.Error("required secure channel accepted for a guest without an agent")
	}
}

func TestCopySparse(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "src")
	f, _ := os.Create(src)
	f.Truncate(8 << 20)
	f.WriteAt([]byte("head"), 0)
	f.WriteAt([]byte("middle"), 4<<20)
	f.WriteAt([]byte("tail"), 8<<20-4)
	f.Close()

	dst := filepath.Join(dir, "dst")
	if err := copyOwned(dst, src, os.Getuid(), 8<<20); err != nil {
		t.Fatal(err)
	}
	a, _ := os.ReadFile(src)
	b, _ := os.ReadFile(dst)
	if string(a) != string(b) {
		t.Fatal("copy differs")
	}
	var st syscall.Stat_t
	syscall.Stat(dst, &st)
	if st.Mode&0o777 != 0o600 {
		t.Errorf("mode %o", st.Mode&0o777)
	}
	var sst syscall.Stat_t
	syscall.Stat(src, &sst)
	if sst.Blocks < 4096 && st.Blocks > sst.Blocks+8 {
		t.Errorf("copy is not sparse: %d blocks against %d", st.Blocks, sst.Blocks)
	}
	if err := copyOwned(dst, src, os.Getuid(), 8<<20); err == nil {
		t.Error("existing destination overwritten")
	}
	if err := copyOwned(filepath.Join(dir, "dst2"), src, os.Getuid(), 1); err == nil {
		t.Error("wrong size accepted")
	}
}

func diskTestPolicy(t *testing.T, name, boot string) *policy.Policy {
	t.Helper()
	p, err := policy.Parse([]byte(`{"version":1,"name":"` + name + `","image":{"min_tier":"fullvm","digests":["sha256:` + diskSum() + `"]},
 "resources":{"vcpus":1,"memory_mib":2048},"gpu":{"mode":"none"},"network":{}` + boot + `}`))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestPrepareDisk(t *testing.T) {
	s := testServer(t)
	s.cfg.DiskDir = filepath.Join(t.TempDir(), "disks")
	writeDiskImage(t, s.cfg.ImagesDir, "vm", diskManifest(nil))
	img, err := LoadImage(s.cfg.ImagesDir, "vm", false, []imagesig.PublicKey{testKey.pub})
	if err != nil {
		t.Fatal(err)
	}
	uid := os.Getuid()
	var cleanups []func() error

	dp, err := s.prepareDisk(diskTestPolicy(t, "vm1", ""), "vm", img, uid, 1000, &cleanups)
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(dp.raw); string(b) != diskContent {
		t.Error("the VM's disk is not a copy of the image")
	}
	if dp.uefi || dp.ephemeral {
		t.Errorf("plan %+v", dp)
	}
	if st, _ := os.Stat(dp.dir); st.Mode().Perm() != 0o711 {
		t.Errorf("dir mode %v", st.Mode().Perm())
	}
	// The VM writes to its own copy; the image stays as signed.
	os.WriteFile(dp.raw, []byte("changed by the guest"), 0o600)
	os.Truncate(dp.raw, int64(len(diskContent)))
	if b, _ := os.ReadFile(img.Disk.Path); string(b) != diskContent {
		t.Error("the installed image was written to")
	}
	// A later start keeps the guest's changes, for the owner and root only.
	for _, owner := range []int{1000, 0} {
		dp2, err := s.prepareDisk(diskTestPolicy(t, "vm1", ""), "vm", img, uid, owner, &cleanups)
		if err != nil {
			t.Errorf("owner %d: %v", owner, err)
			continue
		}
		if b, _ := os.ReadFile(dp2.raw); !strings.HasPrefix(string(b), "changed by the guest") {
			t.Error("a restart reset the disk")
		}
	}
	if _, err := s.prepareDisk(diskTestPolicy(t, "vm1", ""), "vm", img, uid, 1001, &cleanups); err == nil || !strings.Contains(err.Error(), "belongs to another user") {
		t.Errorf("other user: %v", err)
	}
	// A start told to attach the kept disk finds it, for its owner only, and
	// refuses a disk that is not there rather than make a fresh one.
	if err := s.checkReattach(diskTestPolicy(t, "vm1", ""), 1000, helperipc.ReattachDisk); err != nil {
		t.Errorf("reattach: %v", err)
	}
	if err := s.checkReattach(diskTestPolicy(t, "vm1", ""), 1001, helperipc.ReattachDisk); err == nil || !strings.Contains(err.Error(), "belongs to another user") {
		t.Errorf("reattach by another user: %v", err)
	}
	if err := s.checkReattach(diskTestPolicy(t, "vm9", ""), 1000, helperipc.ReattachDisk); err == nil || !strings.Contains(err.Error(), "no kept disk") {
		t.Errorf("reattach of a missing disk: %v", err)
	}
	// A different image, or a request for a throwaway disk, never replaces it.
	if _, err := s.prepareDisk(diskTestPolicy(t, "vm1", ""), "other", img, uid, 1000, &cleanups); err == nil || !strings.Contains(err.Error(), "made from the image vm") {
		t.Errorf("other image: %v", err)
	}
	if _, err := s.prepareDisk(diskTestPolicy(t, "vm1", `,"boot":{"disk":"ephemeral"}`), "vm", img, uid, 1000, &cleanups); err == nil || !strings.Contains(err.Error(), "persistent disk") {
		t.Errorf("ephemeral over persistent: %v", err)
	}
	os.Truncate(dp.raw, 5)
	if _, err := s.prepareDisk(diskTestPolicy(t, "vm1", ""), "vm", img, uid, 1000, &cleanups); err == nil {
		t.Error("changed disk size accepted")
	}

	// Listing and removing.
	if l, _ := s.disks(1000); len(l) != 1 || len(l[0].ID) < 20 || l[0].Name != "vm1" || l[0].Image != "vm" || l[0].Bytes != uint64(len(diskContent)) {
		t.Errorf("list: %+v", l)
	}
	if l, _ := s.disks(1001); len(l) != 0 {
		t.Errorf("other user sees %+v", l)
	}
	if err := s.removeDisk("vm1", 1001, ""); err == nil {
		t.Error("other user removed the disk")
	}
	if err := s.removeDisk("vm1", 1000, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(dp.dir); !os.IsNotExist(err) {
		t.Error("disk directory still there")
	}
	if err := s.removeDisk("vm1", 0, ""); err == nil {
		t.Error("removing a missing disk reported success")
	}
	if err := s.removeDisk("../x", 0, ""); err == nil {
		t.Error("path in name accepted")
	}

	// An ephemeral disk is made fresh and marked as such.
	dp3, err := s.prepareDisk(diskTestPolicy(t, "vm2", `,"boot":{"disk":"ephemeral"}`), "vm", img, uid, 1000, &cleanups)
	if err != nil || !dp3.ephemeral {
		t.Fatalf("ephemeral: %v %+v", err, dp3)
	}
	if l, _ := s.disks(0); len(l) != 1 || !l[0].Ephemeral {
		t.Errorf("list: %+v", l)
	}
	// Left behind by a killed helper: the next start makes a new one.
	os.WriteFile(dp3.raw, []byte("stale"), 0o600)
	os.Truncate(dp3.raw, int64(len(diskContent)))
	dp4, err := s.prepareDisk(diskTestPolicy(t, "vm2", `,"boot":{"disk":"ephemeral"}`), "vm", img, uid, 1000, &cleanups)
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(dp4.raw); string(b) != diskContent {
		t.Error("a stale temporary disk was reused")
	}

	// The hash check can be turned off per VM, and is on by default.
	os.WriteFile(img.Disk.Path, []byte(strings.Replace(diskContent, "not", "NOT", 1)), 0o644)
	s.diskOK = nil
	if _, err := s.prepareDisk(diskTestPolicy(t, "vm3", ""), "vm", img, uid, 1000, &cleanups); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Errorf("swapped image: %v", err)
	}
	if _, err := os.Stat(filepath.Join(s.cfg.DiskDir, "vm3")); !os.IsNotExist(err) {
		t.Error("a refused start left a disk behind")
	}
	off, err := policy.Parse([]byte(`{"version":1,"name":"vm3","image":{"min_tier":"fullvm","digests":["sha256:` + diskSum() + `"],"disk_verify":"off_insecure"},
 "resources":{"vcpus":1,"memory_mib":2048},"gpu":{"mode":"none"},"network":{}}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.prepareDisk(off, "vm", img, uid, 1000, &cleanups); err != nil {
		t.Errorf("with the check off: %v", err)
	}
}

func TestPrepareDiskUEFI(t *testing.T) {
	s := testServer(t)
	s.cfg.DiskDir = filepath.Join(t.TempDir(), "disks")
	writeDiskImage(t, s.cfg.ImagesDir, "vm", diskManifest(func(m string) string { return strings.Replace(m, `"bios"`, `"uefi"`, 1) }))
	img, err := LoadImage(s.cfg.ImagesDir, "vm", false, []imagesig.PublicKey{testKey.pub})
	if err != nil {
		t.Fatal(err)
	}
	var cleanups []func() error
	if _, err := s.prepareDisk(diskTestPolicy(t, "efi", ""), "vm", img, os.Getuid(), 0, &cleanups); err == nil || !strings.Contains(err.Error(), "OVMF") {
		t.Fatalf("no firmware: %v", err)
	}
	vars := filepath.Join(t.TempDir(), "VARS.fd")
	os.WriteFile(vars, []byte("empty variable store"), 0o644)
	s.cfg.OVMFCode, s.cfg.OVMFVars = "/usr/share/OVMF/OVMF_CODE.fd", vars
	dp, err := s.prepareDisk(diskTestPolicy(t, "efi", ""), "vm", img, os.Getuid(), 0, &cleanups)
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(dp.vars); string(b) != "empty variable store" || !dp.uefi {
		t.Errorf("variable store: %q %+v", b, dp)
	}
	// Changing the firmware of an existing disk is refused.
	writeDiskImage(t, s.cfg.ImagesDir, "vm", diskManifest(nil))
	bios, _ := LoadImage(s.cfg.ImagesDir, "vm", false, []imagesig.PublicKey{testKey.pub})
	if _, err := s.prepareDisk(diskTestPolicy(t, "efi", ""), "vm", bios, os.Getuid(), 0, &cleanups); err == nil || !strings.Contains(err.Error(), "firmware") {
		t.Errorf("firmware change: %v", err)
	}
}

func TestImagesListsDisk(t *testing.T) {
	s := testServer(t)
	keys := t.TempDir()
	os.Chmod(keys, 0o755)
	pub, _ := os.ReadFile(filepath.Join(keys, "x"))
	_ = pub
	s.cfg.ImageKeysDir = keys
	pubF, privF, _ := imagesig.Generate()
	os.WriteFile(filepath.Join(keys, "me.pub"), pubF, 0o644)
	priv, _ := imagesig.ParsePrivate(privF)
	m := diskManifest(nil)
	img := filepath.Join(s.cfg.ImagesDir, "vm")
	os.MkdirAll(img, 0o755)
	os.Chmod(s.cfg.ImagesDir, 0o755)
	os.WriteFile(filepath.Join(img, "manifest.json"), []byte(m), 0o644)
	os.WriteFile(filepath.Join(img, "manifest.sig"), imagesig.Sign(priv, "vm", []byte(m)), 0o644)
	os.WriteFile(filepath.Join(img, "disk.raw"), []byte(diskContent), 0o644)
	os.MkdirAll(s.cfg.MinReleaseDir, 0o755)
	os.Chmod(s.cfg.MinReleaseDir, 0o755)

	l := s.images()
	if len(l) != 1 || l[0].Error != "" || l[0].Boot != "disk" || l[0].Tier != "fullvm" || l[0].Bytes != uint64(len(diskContent)) {
		t.Fatalf("images: %+v", l)
	}

	// Signing it again keeps the disk and raises the release; a changed disk entry is refused.
	sign := func(m string) error { return s.signImage("vm", []byte(m), imagesig.Sign(priv, "vm", []byte(m))) }
	if err := sign(strings.Replace(m, `"release":1`, `"release":2`, 1)); err != nil {
		t.Fatal(err)
	}
	if err := sign(strings.Replace(strings.Replace(m, `"release":1`, `"release":3`, 1), diskSum(), strings.Repeat("0", 64), 1)); err == nil || !strings.Contains(err.Error(), "does not describe") {
		t.Errorf("changed hash: %v", err)
	}
	if n, _ := ReadMinRelease(s.cfg.MinReleaseDir, "vm", false); n != 2 {
		t.Errorf("minimum release %d", n)
	}
}

func TestDiskOpsRejectExtras(t *testing.T) {
	s := testServer(t)
	for name, req := range map[string]helperipc.Request{
		"disks with port":   {Op: helperipc.OpDisks, Name: "x", Port: 1},
		"disk-rm with port": {Op: helperipc.OpDiskRemove, Name: "x", Port: 1},
		"powerdown policy":  {Op: helperipc.OpPowerdown, Name: "x", Policy: "x"},
		"owner on stop":     {Op: helperipc.OpStop, Name: "x", Owner: 5},
		"disk ID on disks":  {Op: helperipc.OpDisks, Name: "x", ExpectedDiskID: "D"},
		"disk ID on vault":  {Op: helperipc.OpVaultRemove, Name: "x", ExpectedDiskID: "D"},
		"vault ID on disk":  {Op: helperipc.OpDiskRemove, Name: "x", ExpectedVaultID: "V"},
	} {
		if resp := s.Do(req); resp.Error == "" {
			t.Errorf("%s accepted", name)
		}
	}
	if resp := s.Do(helperipc.Request{Op: helperipc.OpPowerdown, Name: "ghost"}); !strings.Contains(resp.Error, "not running") {
		t.Errorf("powerdown of a VM that is not running: %q", resp.Error)
	}
	if resp := s.Do(helperipc.Request{Op: helperipc.OpDisks, Owner: 5}); resp.Error != "" {
		t.Errorf("disks: %q", resp.Error)
	}
}

func TestSandboxSpecForDiskBoot(t *testing.T) {
	s := testServer(t)
	s.cfg.SandboxRoot = "/run/scuro-helper/sandbox-root"
	c := vm.Config{
		Arch: "amd64", QEMU: "/usr/bin/qemu-system-x86_64", Name: "imp", CID: 1001, VCPUs: 2, MemoryMiB: 2048,
		Disk: "/var/lib/scuro/disks/imp/disk.raw", DiskBus: vm.DiskVirtio,
		UEFICode: "/usr/share/OVMF/OVMF_CODE_4M.fd", UEFIVars: "/var/lib/scuro/disks/imp/vars.fd",
		AgentConfig: "/run/scuro-helper/vms/imp/agent.conf", PeerDisk: "/run/scuro-helper/vms/imp/peer.img",
		ConsoleLog: "/var/log/scuro/imp.console",
	}
	r := &running{runDir: "/run/scuro-helper/vms/imp", qmp: "/run/scuro-helper/vms/imp/qmp.sock"}
	sp := s.sandboxSpec(&c, r, 64000)
	writable := map[string]bool{}
	for _, b := range sp.Binds {
		writable[b.Src] = b.Writable
	}
	for src, want := range map[string]bool{
		"/var/lib/scuro/disks/imp/disk.raw": true, "/var/lib/scuro/disks/imp/vars.fd": true,
		"/usr/share/OVMF/OVMF_CODE_4M.fd": false, "/run/scuro-helper/vms/imp/agent.conf": false,
		"/run/scuro-helper/vms/imp/peer.img": false,
	} {
		w, ok := writable[src]
		if !ok || w != want {
			t.Errorf("%s: bound=%v writable=%v, want writable=%v", src, ok, w, want)
		}
	}
	a, err := c.Argv()
	if err != nil {
		t.Fatal(err)
	}
	argv := strings.Join(a, " ")
	for _, host := range []string{"/var/lib/scuro/disks", "/usr/share/OVMF", "/run/scuro-helper/vms/imp/agent.conf"} {
		if strings.Contains(argv, host) {
			t.Errorf("host path %s reaches QEMU's command line inside the sandbox:\n%s", host, argv)
		}
	}
}

// A disk that an earlier import left readable by others is made private when
// the helper, as root, loads it.
func TestLoadDiskImageMakesAnOldDiskPrivate(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root, as the helper runs")
	}
	keys := []imagesig.PublicKey{testKey.pub}
	dir := t.TempDir()
	writeDiskImage(t, dir, "vm", diskManifest(nil))
	disk := filepath.Join(dir, "vm", "disk.raw")
	if _, err := LoadImage(dir, "vm", true, keys); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(disk)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("disk mode %o, want 600", st.Mode().Perm())
	}
}
