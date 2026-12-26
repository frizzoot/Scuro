package cli

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"scuro/internal/arch"
)

func TestMain(m *testing.M) {
	// limitArgv starts /proc/self/exe, which is this test binary.
	if len(os.Args) > 1 && os.Args[1] == "--import-tool" {
		os.Exit(runImportTool(os.Args[2:]))
	}
	arch.SetHost("amd64") // the images in these tests are for x86-64
	rc := m.Run()
	os.Exit(rc)
}

func TestParseQemuInfo(t *testing.T) {
	disk := filepath.Join(t.TempDir(), "d.vmdk")
	os.WriteFile(disk, nil, 0o600)
	file := `"children":[{"name":"file","info":{"filename":"` + disk + `","format":"file","children":[],"format-specific":{"type":"file","data":{}}}}]`
	qcow := func(data string) string {
		return `{"virtual-size":1,"format":"qcow2",` + file + `,"format-specific":{"type":"qcow2","data":{` + data + `}}}`
	}
	plainQcow := `"compat":"1.1","compression-type":"zlib","lazy-refcounts":false,"refcount-bits":16,"corrupt":false,"extended-l2":false`
	cases := []struct{ name, json, want string }{
		{"plain", `{"virtual-size":1024}`, ""},
		{"qcow2", qcow(plainQcow), ""},
		{"qcow2 data file", qcow(plainQcow + `,"data-file":"/home/u/.ssh/id_ed25519","data-file-raw":true`), "another file"},
		{"qcow2 data file raw only", qcow(plainQcow + `,"data-file-raw":true`), "another file"},
		{"qcow2 encrypted", qcow(plainQcow + `,"encrypt":{"format":"luks"}`), "is encrypted"},
		{"qcow2 unknown key", qcow(plainQcow + `,"new-feature":1`), "does not import (new-feature)"},
		{"unknown format type", `{"format-specific":{"type":"future","data":{"a":1}}}`, "does not import (future)"},
		{"backing", `{"virtual-size":1,"backing-filename":"/etc/shadow"}`, "depends on another file"},
		{"full backing", `{"full-backing-filename":"/x"}`, "depends on another file"},
		{"own extent", `{"virtual-size":1,"format-specific":{"type":"vmdk","data":{"parent-cid":4294967295,"extents":[{"filename":"` + disk + `"}]}}}`, ""},
		{"other extent", `{"format-specific":{"type":"vmdk","data":{"extents":[{"filename":"/home/u/.ssh/id_ed25519"}]}}}`, "separate extent"},
		{"vmdk parent", `{"format-specific":{"type":"vmdk","data":{"parent-cid":12,"extents":[]}}}`, "parent disk"},
		{"other child", `{"children":[{"name":"data-file","info":{"filename":"/home/u/.ssh/id_ed25519","format":"file"}}]}`, "uses another file"},
		{"child without report", `{"children":[{"name":"data-file"}]}`, "does not describe"},
		{"child with backing", `{"children":[{"name":"file","info":{"filename":"` + disk + `","backing-filename":"/x"}}]}`, "depends on another file"},
		{"bad json", `x`, "could not read"},
	}
	for _, c := range cases {
		_, err := parseQemuInfo([]byte(c.json), disk)
		if (c.want == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), c.want)) {
			t.Errorf("%s: err = %v, want %q", c.name, err, c.want)
		}
	}
}

// qemuTestDisks makes a plain qcow2 disk and one whose external data file is a
// host file holding a marker, the shape of the attack in OSSA-2024-001.
func qemuTestDisks(t *testing.T) (qemuImg, dir, plain, evil string) {
	t.Helper()
	qi, err := exec.LookPath("qemu-img")
	if err != nil {
		t.Skip("needs qemu-img")
	}
	dir = t.TempDir()
	secret := filepath.Join(dir, "secret.key")
	os.WriteFile(secret, bytes.Repeat([]byte("SECRETSECRET"), 1<<17), 0o600)
	plain, evil = filepath.Join(dir, "plain.qcow2"), filepath.Join(dir, "evil.qcow2")
	for _, argv := range [][]string{
		{"create", "-q", "-f", "qcow2", plain, "1M"},
		{"create", "-q", "-f", "qcow2", "-o", "data_file=" + filepath.Join(dir, "placeholder.raw") + ",data_file_raw=on", evil, "1M"},
		{"amend", "-q", "-f", "qcow2", "-o", "data_file=" + secret + ",data_file_raw=on", evil},
	} {
		if out, err := exec.Command(qi, argv...).CombinedOutput(); err != nil {
			t.Skipf("qemu-img %s: %v: %s", argv[0], err, out)
		}
	}
	return qi, dir, plain, evil
}

func TestExternalDataFileIsRefused(t *testing.T) {
	qi, _, plain, evil := qemuTestDisks(t)
	if _, err := checkNoExternalRefs(qi, "qcow2", plain, importSandboxAvailable()); err != nil {
		t.Errorf("plain disk: %v", err)
	}
	_, err := checkNoExternalRefs(qi, "qcow2", evil, importSandboxAvailable())
	if err == nil || !strings.Contains(err.Error(), "another file") {
		t.Errorf("a disk with an external data file: err = %v", err)
	}
}

func convertWith(t *testing.T, qi, disk, staged string, sandbox bool) error {
	t.Helper()
	os.Remove(staged)
	if err := createPrivate(staged); err != nil {
		t.Fatal(err)
	}
	os.Truncate(staged, 1<<20)
	argv := limitArgv([]string{qi, "convert", "-n", "-f", "qcow2", "-O", "raw", "--", disk, staged}, 2<<30, sandbox, []string{disk}, []string{staged})
	return exec.Command(argv[0], argv[1:]...).Run()
}

// The launcher's file sandbox is the second line behind the report checks: with
// the checks out of the picture, qemu-img still cannot read the other file.
func TestSandboxKeepsQemuImgToTheDisk(t *testing.T) {
	if !importSandboxAvailable() {
		t.Skip("needs Landlock")
	}
	qi, dir, plain, evil := qemuTestDisks(t)
	staged := filepath.Join(dir, "staged.raw")
	// Without the sandbox the attack works, so the test below proves something.
	if err := convertWith(t, qi, evil, staged, false); err != nil {
		t.Skipf("this qemu-img does not follow the data file: %v", err)
	}
	if data, _ := os.ReadFile(staged); !bytes.Contains(data, []byte("SECRETSECRET")) {
		t.Skip("this qemu-img did not copy the data file")
	}
	convertWith(t, qi, evil, staged, true)
	if data, _ := os.ReadFile(staged); bytes.Contains(data, []byte("SECRET")) {
		t.Error("the sandboxed qemu-img copied the other file")
	}
	if err := convertWith(t, qi, plain, staged, true); err != nil {
		t.Errorf("the sandboxed qemu-img could not convert the disk it was given: %v", err)
	}
}

func TestCreatePrivate(t *testing.T) {
	p := filepath.Join(t.TempDir(), "stage.raw")
	if err := createPrivate(p); err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(p); st.Mode().Perm() != 0o600 {
		t.Errorf("mode = %v", st.Mode().Perm())
	}
	if err := createPrivate(p); !errors.Is(err, os.ErrExist) {
		t.Errorf("second create: %v", err)
	}
}
