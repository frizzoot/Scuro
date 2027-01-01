package vaultbackup

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"testing"

	"scuro/internal/strictjson"
	"scuro/internal/vaultformat"
)

func recoveryFixture(t *testing.T) ([]byte, string) {
	t.Helper()
	key, recipient, _, err := GenerateKeys()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { clear(key) })
	return key, recipient
}

func diskFixture(t *testing.T, marker byte) []byte {
	t.Helper()
	disk := make([]byte, 16<<20)
	header, err := (vaultformat.Header{Kind: vaultformat.KindSealed, Blob: []byte("sealed-key")}).Encode()
	if err != nil {
		t.Fatal(err)
	}
	copy(disk, header)
	disk[len(disk)-1] = marker
	return disk
}
func archiveFixture(t *testing.T, recipient string, disk []byte) []byte {
	t.Helper()
	var out bytes.Buffer
	_, err := Write(&out, bytes.NewReader(disk), Manifest{Version: Version, Name: "project", MiB: 16},
		[]StateFile{{Name: "tpm2-00.permall", Data: []byte("PRIVATE-TPM-STATE")}}, recipient)
	if err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func TestBackupRoundTrip(t *testing.T) {
	key, recipient := recoveryFixture(t)
	disk := diskFixture(t, 17)
	archive := archiveFixture(t, recipient, disk)
	if bytes.Contains(archive, []byte("PRIVATE-TPM-STATE")) || bytes.Contains(archive, key) {
		t.Fatal("backup exposed unlocking material")
	}
	var restored bytes.Buffer
	m, files, err := Read(bytes.NewReader(archive), &restored, key)
	if err != nil {
		t.Fatal(err)
	}
	defer ClearState(files)
	if m.Name != "project" || len(files) != 1 || string(files[0].Data) != "PRIVATE-TPM-STATE" || !bytes.Equal(restored.Bytes(), disk) {
		t.Fatal("round trip changed vault contents or key state")
	}
	if _, _, err := Inspect(bytes.NewReader(archive), io.Discard); err != nil {
		t.Fatal(err)
	}
}

func entries(t *testing.T, archive []byte) (map[string][]byte, []string) {
	t.Helper()
	tr := tar.NewReader(bytes.NewReader(archive))
	out := map[string][]byte{}
	var names []string
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(tr)
		if err != nil {
			t.Fatal(err)
		}
		out[h.Name] = b
		names = append(names, h.Name)
	}
	return out, names
}
func repack(t *testing.T, data map[string][]byte, names []string) []byte {
	t.Helper()
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	for _, name := range names {
		if err := entry(tw, name, int64(len(data[name]))); err != nil {
			t.Fatal(err)
		}
		tw.Write(data[name])
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestBackupWrongKeyAndMismatchedComponents(t *testing.T) {
	key, recipient := recoveryFixture(t)
	wrong, _ := recoveryFixture(t)
	archive := archiveFixture(t, recipient, diskFixture(t, 1))
	if _, files, err := Read(bytes.NewReader(archive), io.Discard, wrong); err == nil || len(files) != 0 {
		t.Fatal("wrong key accepted")
	}
	a, names := entries(t, archive)
	other, _ := entries(t, archiveFixture(t, recipient, diskFixture(t, 2)))
	a["unlock.key"] = other["unlock.key"]
	if _, files, err := Read(bytes.NewReader(repack(t, a, names)), io.Discard, key); err == nil || len(files) != 0 {
		t.Fatal("mixed key package accepted")
	}
	// Recompute the public checksum after modifying the disk. The checksum
	// bound inside the encrypted package must still reject the modification.
	a, names = entries(t, archive)
	a["vault.raw"][len(a["vault.raw"])-1] ^= 1
	var m Manifest
	json.Unmarshal(a["manifest.json"], &m)
	hash := sha256.Sum256(a["vault.raw"])
	m.DiskSHA256 = hex.EncodeToString(hash[:])
	a["manifest.json"], _ = json.Marshal(m)
	if _, files, err := Read(bytes.NewReader(repack(t, a, names)), io.Discard, key); err == nil || len(files) != 0 {
		t.Fatal("public checksum rewrite bypassed encrypted binding")
	}
}

func TestBackupArchiveRefusals(t *testing.T) {
	_, recipient := recoveryFixture(t)
	valid := archiveFixture(t, recipient, diskFixture(t, 1))
	for _, cut := range []int{0, 100, 512, 1 << 20, len(valid) - 1, len(valid) - 1024} {
		if _, _, err := Inspect(bytes.NewReader(valid[:cut]), io.Discard); err == nil {
			t.Errorf("truncation at %d accepted", cut)
		}
	}
	if _, _, err := Inspect(io.MultiReader(bytes.NewReader(valid), strings.NewReader("trailing")), io.Discard); err == nil {
		t.Fatal("trailing data accepted")
	}
	data, names := entries(t, valid)
	version := func(n int) string { return fmt.Sprintf(`"version":%d,`, n) }
	for change, with := range map[string]string{`{"version":`: `{"future_field":true,"version":`, version(Version): version(Version + 1)} {
		later, _ := entries(t, valid)
		later["manifest.json"] = bytes.Replace(later["manifest.json"], []byte(change), []byte(with), 1)
		file := repack(t, later, names)
		if _, _, err := Inspect(bytes.NewReader(file), io.Discard); !strictjson.IsNewer(err) {
			t.Errorf("a backup with %s: %v", with, err)
		}
	}
	oversized, _ := entries(t, valid)
	oversized["manifest.json"] = bytes.Repeat([]byte("x"), MaxManifest+1)
	if _, _, err := Inspect(bytes.NewReader(repack(t, oversized, names)), io.Discard); err == nil {
		t.Fatal("oversized manifest accepted")
	}
	for _, name := range []string{"../vault.raw", "/vault.raw", "other.raw"} {
		changed := map[string][]byte{}
		for k, v := range data {
			changed[k] = v
		}
		changed[name] = data["vault.raw"]
		if _, _, err := Inspect(bytes.NewReader(repack(t, changed, append([]string{name}, names[1:]...))), io.Discard); err == nil {
			t.Errorf("unsafe entry %q accepted", name)
		}
	}
	if _, _, err := Inspect(bytes.NewReader(repack(t, data, append(names, "manifest.json"))), io.Discard); err == nil {
		t.Fatal("extra entry accepted")
	}
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	tw.WriteHeader(&tar.Header{Name: "vault.raw", Typeflag: tar.TypeSymlink, Linkname: "/etc/shadow", Format: tar.FormatUSTAR})
	tw.Close()
	if _, _, err := Inspect(&b, io.Discard); err == nil {
		t.Fatal("archive symlink accepted")
	}
	b.Reset()
	tw = tar.NewWriter(&b)
	tw.WriteHeader(&tar.Header{Name: "vault.raw", Typeflag: tar.TypeReg, Size: MaxDisk + 1, Format: tar.FormatUSTAR})
	if _, _, err := Inspect(&b, io.Discard); err == nil {
		t.Fatal("oversized disk accepted")
	}
}

func TestBackupRejectsUnsafeNamesInsideEncryptedPackage(t *testing.T) {
	key, pub := recoveryFixture(t)
	data, names := entries(t, archiveFixture(t, pub, diskFixture(t, 1)))
	var m Manifest
	if err := Decode(data["manifest.json"], &m); err != nil {
		t.Fatal(err)
	}
	plain, err := json.Marshal(keys{Manifest: m, Files: []StateFile{{Name: "../tpm2-00.permall", Data: []byte("state")}}})
	if err != nil {
		t.Fatal(err)
	}
	defer clear(plain)
	recipient, err := parseRecipient(pub)
	if err != nil {
		t.Fatal(err)
	}
	data["unlock.key"], err = sealRecovery(m, recipient, plain)
	if err != nil {
		t.Fatal(err)
	}
	if _, files, err := Read(bytes.NewReader(repack(t, data, names)), io.Discard, key); err == nil || len(files) != 0 {
		t.Fatal("encrypted traversal filename accepted")
	}
}

func TestBackupMetadataAndStateBounds(t *testing.T) {
	for _, data := range []string{
		`{"version":1,"version":2}`, "{\"name\":\"a\",\"Name\":\"b\"}",
		"{\"name\":\"a\",\"ver\u017fion\":1}", "{\"version\":1,\"ver\u017fion\":2}",
		`{"unknown":true}`, "{} {}", "{\"version\":1} trailing", strings.Repeat("[", 20) + strings.Repeat("]", 20),
	} {
		var m Manifest
		if err := Decode([]byte(data), &m); err == nil {
			t.Errorf("metadata accepted: %s", data)
		}
	}
	for _, files := range [][]StateFile{
		nil, {{Name: "../tpm2-00.permall", Data: []byte("x")}},
		{{Name: "tpm2-00.permall", Data: []byte("x")}, {Name: "tpm2-00.permall", Data: []byte("y")}},
		{{Name: "tpm2-00.permall", Data: make([]byte, MaxState+1)}},
	} {
		if err := validateState(files); err == nil {
			t.Fatal("invalid TPM state accepted")
		}
	}
}

func FuzzInspect(f *testing.F) {
	f.Add([]byte("not a backup"))
	var seed bytes.Buffer
	tw := tar.NewWriter(&seed)
	tw.WriteHeader(&tar.Header{Name: "vault.raw", Mode: 0600, Size: 16 << 20, Typeflag: tar.TypeReg, Format: tar.FormatUSTAR})
	h, _ := (vaultformat.Header{Kind: vaultformat.KindSealed, Blob: []byte("sealed")}).Encode()
	tw.Write(h)
	f.Add(seed.Bytes())
	f.Fuzz(func(t *testing.T, b []byte) { Inspect(bytes.NewReader(b), io.Discard) })
}

func FuzzBackupMetadata(f *testing.F) {
	f.Add([]byte("{\"version\":1,\"name\":\"project\",\"mib\":16}"))
	f.Add([]byte("{\"manifest\":{},\"files\":[]}"))
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > MaxManifest {
			return
		}
		var m Manifest
		Decode(b, &m)
		var k keys
		Decode(b, &k)
		ClearState(k.Files)
	})
}

// countingReader records how much of the backup a check read.
type countingReader struct {
	r io.ReaderAt
	n int64
}

func (c *countingReader) ReadAt(p []byte, off int64) (int, error) {
	n, err := c.r.ReadAt(p, off)
	c.n += int64(n)
	return n, err
}

// The recovery key is tried from the end of the file, so a wrong key does not
// cost a read of the disk.
// A later version can change all of the metadata.
func TestBackupOfNewerVersion(t *testing.T) {
	key, recipient := recoveryFixture(t)
	data, names := entries(t, archiveFixture(t, recipient, diskFixture(t, 3)))
	for _, manifest := range []string{`{"version":9}`, `{"version":9,"name":["a"],"boot":` + strings.Repeat("[", 20) + strings.Repeat("]", 20) + `}`, `{"version":1,"future_field":["a"]}`} {
		data["manifest.json"] = []byte(manifest)
		archive := repack(t, data, names)
		if _, _, err := Read(bytes.NewReader(archive), io.Discard, key); !strictjson.IsNewer(err) {
			t.Errorf("read %s: %v", manifest, err)
		}
		if _, err := Preflight(bytes.NewReader(archive), int64(len(archive)), key); !strictjson.IsNewer(err) {
			t.Errorf("preflight %s: %v", manifest, err)
		}
	}
}

func TestPreflightTriesTheKeyWithoutTheDisk(t *testing.T) {
	key, recipient := recoveryFixture(t)
	wrong, _ := recoveryFixture(t)
	archive := archiveFixture(t, recipient, diskFixture(t, 3))
	size := int64(len(archive))

	reader := &countingReader{r: bytes.NewReader(archive)}
	m, err := Preflight(reader, size, key)
	if err != nil || m.Name != "project" || m.MiB != 16 {
		t.Fatalf("right key: %+v %v", m, err)
	}
	if reader.n > 1<<20 {
		t.Fatalf("read %d bytes of a %d byte backup", reader.n, size)
	}
	reader = &countingReader{r: bytes.NewReader(archive)}
	if _, err := Preflight(reader, size, wrong); err == nil || !strings.Contains(err.Error(), "public recovery key with fingerprint") {
		t.Fatalf("wrong key: %v", err)
	}
	if reader.n > 1<<20 {
		t.Fatalf("a wrong key read %d bytes", reader.n)
	}
	// A file cut short, and a package that belongs to another disk, fail as well.
	if _, err := Preflight(bytes.NewReader(archive[:len(archive)/2]), int64(len(archive)/2), key); err == nil {
		t.Fatal("a cut file was accepted")
	}
	a, names := entries(t, archive)
	other, _ := entries(t, archiveFixture(t, recipient, diskFixture(t, 4)))
	a["unlock.key"] = other["unlock.key"]
	mixed := repack(t, a, names)
	if _, err := Preflight(bytes.NewReader(mixed), int64(len(mixed)), key); err == nil {
		t.Fatal("a mixed key package was accepted")
	}
}
