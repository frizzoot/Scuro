package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"scuro/internal/digest"
	"scuro/internal/imagesig"
	"scuro/internal/term"
)

func TestSanitizeName(t *testing.T) {
	for in, want := range map[string]string{
		"Web Server":            "web-server",
		"db_01":                 "db-01",
		"  --odd--  ":           "odd",
		"1st-vm":                "vm-1st-vm",
		"Ünï":                   "n",
		"":                      "",
		"!!!":                   "",
		strings.Repeat("a", 80): strings.Repeat("a", 63),
	} {
		if got := sanitizeName(in); got != want {
			t.Errorf("sanitizeName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestHumanBytes(t *testing.T) {
	for in, want := range map[uint64]string{0: "0 B", 1023: "1023 B", 1 << 10: "1.0 KiB", 3 << 30: "3.0 GiB", 5 << 40: "5.0 TiB"} {
		if got := term.HumanBytes(in); got != want {
			t.Errorf("humanBytes(%d) = %q, want %q", in, got, want)
		}
	}
}

func TestImportPolicy(t *testing.T) {
	sum := strings.Repeat("ab", 32)
	p, err := importPolicy("web", 4, 8192, sum, nil)
	if err != nil {
		t.Fatal(err)
	}
	if p.Image.MinTier != "fullvm" || len(p.Image.Digests) != 1 || p.Image.Digests[0] != "sha256:"+sum ||
		p.Resources.VCPUs != 4 || p.Resources.MemoryMiB != 8192 || p.GPU.Mode != "none" {
		t.Errorf("policy %+v", p)
	}
	// Nothing the agent would have to provide is asked for.
	if p.Resources.ScratchMiB != 0 || p.Resources.VaultMiB != 0 || len(p.Volumes) != 0 || p.Network.SecureChannel != "" {
		t.Errorf("policy asks for agent features: %+v", p)
	}
	g, err := importPolicy("web", 4, 8192, sum, []string{"0000:01:00.0", "0000:01:00.1"})
	if err != nil {
		t.Fatal(err)
	}
	if g.GPU.Mode != "vfio" || g.GPU.VRAMWipe != "off_insecure" {
		t.Errorf("gpu policy %+v", g.GPU)
	}
	if _, err := importPolicy("Bad Name", 1, 8192, sum, nil); err == nil {
		t.Error("bad name accepted")
	}
	if _, err := importPolicy("web", 1, 8, sum, nil); err == nil {
		t.Error("tiny memory accepted")
	}
}

func TestSignDiskManifest(t *testing.T) {
	pubF, privF, _ := imagesig.Generate()
	priv, _ := imagesig.ParsePrivate(privF)
	pub, _ := imagesig.ParsePublic(pubF)
	dir := t.TempDir()
	content := []byte("a disk")
	os.WriteFile(filepath.Join(dir, "disk.raw"), content, 0o644)
	sum, _ := digest.FileHex(filepath.Join(dir, "disk.raw"))

	var m importManifest
	m.Version, m.Release, m.Tier, m.Boot = 3, 1, "fullvm", "disk"
	m.Disk.File, m.Disk.Size, m.Disk.SHA256, m.Disk.Firmware, m.Disk.Bus, m.Disk.Agent = "disk.raw", uint64(len(content)), sum, "bios", "virtio", "none"
	text, _ := json.MarshalIndent(&m, "", "  ")
	os.WriteFile(filepath.Join(dir, "manifest.json"), text, 0o644)

	imgs, mins := t.TempDir(), t.TempDir()
	out, sig, got, err := signManifest(priv, "web", dir, 0, imgs, mins)
	if err != nil {
		t.Fatal(err)
	}
	// The manifest says release 1 and nothing is installed, so the next is 2.
	if got.Release != 2 {
		t.Errorf("release %d", got.Release)
	}
	if _, err := imagesig.Verify([]imagesig.PublicKey{pub}, "web", out, sig); err != nil {
		t.Errorf("signature: %v", err)
	}
	if !bytes.Contains(out, []byte(`"boot": "disk"`)) || !bytes.Contains(out, []byte(sum)) {
		t.Errorf("manifest lost the disk entry:\n%s", out)
	}

	// A disk that changed since the import is never signed again.
	os.WriteFile(filepath.Join(dir, "disk.raw"), []byte("changed"), 0o644)
	if _, _, _, err := signManifest(priv, "web", dir, 0, imgs, mins); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Errorf("changed disk: %v", err)
	}
}

func TestParseSha256sum(t *testing.T) {
	good := strings.Repeat("ab", 32)
	if got, err := parseSha256sum(good + "  /var/lib/scuro/images/x/disk.raw\n"); err != nil || got != good {
		t.Fatalf("got %q, %v", got, err)
	}
	for _, bad := range []string{"", "\n", "sha256sum: /x: Permission denied\n", strings.Repeat("AB", 32) + " x", strings.Repeat("a", 63) + " x"} {
		if got, err := parseSha256sum(bad); err == nil {
			t.Fatalf("accepted %q as %q", bad, got)
		}
	}
}

func TestInstalledDiskSumReadsReadableDisk(t *testing.T) {
	path := filepath.Join(t.TempDir(), "disk.raw")
	if err := os.WriteFile(path, []byte("disk"), 0o600); err != nil {
		t.Fatal(err)
	}
	want, err := digest.FileHex(path)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := installedDiskSum(path, io.Discard); err != nil || got != want {
		t.Fatalf("got %q, %v want %q", got, err, want)
	}
	if _, err := installedDiskSum(path+".missing", io.Discard); err == nil || errors.Is(err, fs.ErrPermission) {
		t.Fatalf("missing file: %v", err)
	}
}

// The installed disk holds the guest's data, so no other user may read it.
func TestInstalledDiskIsPrivate(t *testing.T) {
	var chmod, chown string
	for _, st := range diskCopySteps("/tmp/in.raw", "/images/x/disk.raw.new") {
		switch st[0] {
		case "chmod":
			chmod = st[1]
		case "chown":
			chown = st[1]
		}
	}
	if chmod != "0600" || chown != "root:root" {
		t.Fatalf("mode %q owner %q", chmod, chown)
	}
}

// The copy is private from its first byte: the steps make an empty file with
// mode 0600, and cp writes into it without changing its mode.
func TestInstalledDiskCopyIsPrivateWhileWritten(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("the steps set root as the owner")
	}
	dir := t.TempDir()
	raw := filepath.Join(dir, "in.raw")
	if err := os.WriteFile(raw, []byte("guest data"), 0o644); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(dir, "disk.raw.new")
	steps := diskCopySteps(raw, dst)
	if steps[0][0] != "install" || steps[1][0] != "cp" {
		t.Fatalf("steps %q", steps)
	}
	for i, st := range steps[:2] {
		if out, err := exec.Command(st[0], st[1:]...).CombinedOutput(); err != nil {
			t.Fatalf("%q: %v %s", st, err, out)
		}
		fi, err := os.Stat(dst)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("after step %d the copy has mode %o", i, fi.Mode().Perm())
		}
	}
	if b, _ := os.ReadFile(dst); string(b) != "guest data" {
		t.Fatalf("copy holds %q", b)
	}
}

// A relative disk path in a description file is relative to that file's
// directory, and only to it: a file of the same name in the current directory is
// never taken in its place.
func TestSourceDiskPathUsesTheDescriptionFolder(t *testing.T) {
	root := t.TempDir()
	cases := filepath.Join(root, "cases")
	if err := os.Mkdir(cases, 0o755); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(cases, "system.raw"), []byte("x"), 0o644)
	os.WriteFile(filepath.Join(root, "other.raw"), []byte("y"), 0o644)
	t.Chdir(root)
	if got, err := sourceDiskPath("system.raw", cases); err != nil || got != filepath.Join(cases, "system.raw") {
		t.Errorf("from the parent directory: %q %v", got, err)
	}
	abs := filepath.Join(root, "other.raw")
	if got, err := sourceDiskPath(abs, cases); err != nil || got != abs {
		t.Errorf("absolute: %q %v", got, err)
	}
	if got, err := sourceDiskPath("other.raw", ""); err != nil || got != abs {
		t.Errorf("typed command line: %q %v", got, err)
	}
	// The disk is missing next to the description, and the current directory
	// has a file of that name: the import stops and names the expected path.
	if got, err := sourceDiskPath("other.raw", cases); err == nil || got != filepath.Join(cases, "other.raw") ||
		!strings.Contains(err.Error(), "is not at "+filepath.Join(cases, "other.raw")) {
		t.Errorf("missing next to the description: %q %v", got, err)
	}
}

// The review's cases: a disk missing next to its description is never
// replaced by a file of the same name in the current directory, for libvirt and
// QEMU files alike; a disk named on the command line replaces it; a disk
// named by another path to the same file keeps its bus.
func TestImportNeverTakesAnotherFolderDisk(t *testing.T) {
	root := t.TempDir()
	project := filepath.Join(root, "project")
	os.Mkdir(project, 0o755)
	os.WriteFile(filepath.Join(root, "system.raw"), make([]byte, 4096), 0o644)
	os.WriteFile(filepath.Join(project, "start.sh"), []byte("qemu-system-x86_64 -m 1024 -drive file=system.raw,format=raw,if=virtio\n"), 0o644)
	os.WriteFile(filepath.Join(project, "domain.xml"), []byte(`<domain><name>x</name><devices>
	  <disk type='file' device='disk'><driver type='raw'/><source file='system.raw'/><target dev='sda' bus='sata'/></disk>
	</devices></domain>`), 0o644)
	t.Chdir(root)
	key := filepath.Join(root, "no-key")
	for _, desc := range [][]string{{"-qemu-file", "project/start.sh"}, {"-libvirt", "project/domain.xml"}} {
		var out, errOut bytes.Buffer
		err := runImport(append(desc, "-key", key), strings.NewReader(""), &out, &errOut)
		if err == nil || !strings.Contains(err.Error(), "is not at "+filepath.Join(project, "system.raw")) ||
			strings.Contains(out.String(), "Boot disk") {
			t.Errorf("%v: %v\n%s", desc, err, out.String())
		}
		// Naming a replacement is the way to use another file.
		out.Reset()
		err = runImport(append(desc, "-key", key, filepath.Join(root, "system.raw")), strings.NewReader(""), &out, &errOut)
		if err == nil || strings.Contains(err.Error(), "is not at") || !strings.Contains(out.String(), "Boot disk "+filepath.Join(root, "system.raw")) {
			t.Errorf("%v with a named disk: %v\n%s", desc, err, out.String())
		}
	}
	// The disk is next to the description: it is used, and naming it by
	// another path keeps its bus and format.
	os.WriteFile(filepath.Join(project, "system.raw"), make([]byte, 4096), 0o644)
	for _, extra := range [][]string{nil, {filepath.Join(project, "system.raw")}, {"project/system.raw"}} {
		var out, errOut bytes.Buffer
		args := append([]string{"-libvirt", "project/domain.xml", "-key", key}, extra...)
		err := runImport(args, strings.NewReader(""), &out, &errOut)
		if err == nil || strings.Contains(err.Error(), "Name the") || !strings.Contains(out.String(), filepath.Join(project, "system.raw")+" (sda, ") {
			t.Errorf("%q: %v\n%s", extra, err, out.String())
		}
	}
}

// A named pipe is refused at once, before anything opens it to look inside.
func TestImportRefusesAPipeWithoutWaiting(t *testing.T) {
	fifo := filepath.Join(t.TempDir(), "disk.raw")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skip("no named pipes here:", err)
	}
	done := make(chan error, 1)
	go func() {
		var out, errOut bytes.Buffer
		done <- runImport([]string{"-key", "no-key", fifo}, strings.NewReader(""), &out, &errOut)
	}()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "not a regular file") {
			t.Errorf("pipe: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the import waits on a named pipe")
	}
	if k := inputKind(fifo); k != "" {
		t.Errorf("pipe kind %q", k)
	}
	// Only a device is told to copy itself to a file.
	if err := regularDisk(fifo); err == nil {
		t.Error("pipe accepted")
	} else if _, hint := errHint(err); hint != "" {
		t.Errorf("pipe hint %q", hint)
	}
	if err := regularDisk("/dev/null"); err == nil {
		t.Error("device accepted")
	} else if _, hint := errHint(err); !strings.Contains(hint, "Copy the device") {
		t.Errorf("device hint %q", hint)
	}
}

// The disk an import uses and the disks it warns about agree, whichever way
// the boot disk is chosen.
func TestImportWarnsOnlyAboutDisksItSkips(t *testing.T) {
	dir := t.TempDir()
	for _, f := range []string{"data.raw", "system.raw"} {
		os.WriteFile(filepath.Join(dir, f), make([]byte, 4096), 0o644)
	}
	xml := `<domain><name>files</name><devices>
	  <disk type='file' device='disk'><source file='data.raw'/><target dev='vda' bus='virtio'/><boot order='2'/></disk>
	  <disk type='file' device='disk'><source file='system.raw'/><target dev='sda' bus='sata'/><boot order='1'/></disk>
	</devices></domain>`
	desc := filepath.Join(dir, "domain.xml")
	os.WriteFile(desc, []byte(xml), 0o644)
	t.Chdir(t.TempDir())
	for _, extra := range [][]string{nil, {filepath.Join(dir, "system.raw")}} {
		var out, errOut bytes.Buffer
		args := append([]string{"-libvirt", desc, "-key", filepath.Join(dir, "no-key")}, extra...)
		if err := runImport(args, strings.NewReader(""), &out, &errOut); err == nil {
			t.Fatal("import without a key succeeded")
		}
		if !strings.Contains(out.String(), "system.raw (sda, ") || !strings.Contains(errOut.String(), "Disk vda") ||
			strings.Contains(errOut.String(), "Disk sda") {
			t.Errorf("args %q:\n%s\n%s", extra, out.String(), errOut.String())
		}
	}
}
