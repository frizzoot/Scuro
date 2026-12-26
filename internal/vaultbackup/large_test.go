package vaultbackup

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

// virtualArchive is a backup whose disk is zeros that take no memory.
type virtualArchive struct {
	head, tail []byte
	disk       int64
}

func (v *virtualArchive) size() int64 { return int64(len(v.head)) + v.disk + int64(len(v.tail)) }

func (v *virtualArchive) ReadAt(p []byte, off int64) (int, error) {
	n := 0
	for n < len(p) && off < v.size() {
		switch {
		case off < int64(len(v.head)):
			c := copy(p[n:], v.head[off:])
			n, off = n+c, off+int64(c)
		case off < int64(len(v.head))+v.disk:
			c := min(int64(len(p)-n), int64(len(v.head))+v.disk-off)
			clear(p[n : n+int(c)])
			n, off = n+int(c), off+c
		default:
			c := copy(p[n:], v.tail[off-int64(len(v.head))-v.disk:])
			n, off = n+c, off+int64(c)
		}
	}
	if n < len(p) {
		return n, bytes.ErrTooLarge
	}
	return n, nil
}

// The default GPU vault is 20 GiB, past the 8 GiB that a USTAR header can
// state. Its entry gets a GNU header of the same single block, which the
// reader accepts and the recovery-key preflight steps over.
func TestLargeVaultBackupHeader(t *testing.T) {
	key, recipient := recoveryFixture(t)
	const mib = 20480
	size := int64(mib) << 20

	var head bytes.Buffer
	if err := entry(tar.NewWriter(&head), "vault.raw", size); err != nil {
		t.Fatalf("a 20 GiB disk entry: %v", err)
	}
	if head.Len() != 512 {
		t.Fatalf("the disk header is %d bytes, want one block", head.Len())
	}
	h, err := next(tar.NewReader(bytes.NewReader(head.Bytes())), "vault.raw", MaxDisk)
	if err != nil || h.Format != tar.FormatGNU || h.Size != size {
		t.Fatalf("read back: %+v %v", h, err)
	}

	// A small disk keeps the USTAR header of earlier versions.
	var small bytes.Buffer
	entry(tar.NewWriter(&small), "vault.raw", maxUSTAR-1<<20)
	if h, err := tar.NewReader(bytes.NewReader(small.Bytes())).Next(); err != nil || h.Format != tar.FormatUSTAR {
		t.Fatalf("a disk under 8 GiB: %+v %v", h, err)
	}
	// A GNU header is only accepted where USTAR cannot hold the size.
	var gnuSmall bytes.Buffer
	tar.NewWriter(&gnuSmall).WriteHeader(&tar.Header{Name: "vault.raw", Mode: 0600, Size: 16 << 20, Typeflag: tar.TypeReg, Format: tar.FormatGNU})
	if _, err := next(tar.NewReader(bytes.NewReader(gnuSmall.Bytes())), "vault.raw", MaxDisk); err == nil {
		t.Fatal("a GNU header for a small disk was accepted")
	}

	pub, err := parseRecipient(recipient)
	if err != nil {
		t.Fatal(err)
	}
	m := Manifest{Version: Version, Name: "gpu", MiB: mib, DiskSHA256: strings.Repeat("0", 64), RecipientFingerprint: recipientFingerprint(pub)}
	plain, _ := json.Marshal(keys{Manifest: m, Files: []StateFile{{Name: "tpm2-00.permall", Data: []byte("state")}}})
	sealed, err := sealRecovery(m, pub, plain)
	if err != nil {
		t.Fatal(err)
	}
	manifest, _ := json.Marshal(m)
	var tail bytes.Buffer
	tw := tar.NewWriter(&tail)
	for _, e := range []struct {
		name string
		data []byte
	}{{"manifest.json", manifest}, {"unlock.key", sealed}} {
		if err := entry(tw, e.name, int64(len(e.data))); err != nil {
			t.Fatal(err)
		}
		tw.Write(e.data)
	}
	tw.Close()
	archive := &virtualArchive{head: head.Bytes(), tail: tail.Bytes(), disk: size}
	got, err := Preflight(archive, archive.size(), key)
	if err != nil || got.MiB != mib || got.Name != "gpu" {
		t.Fatalf("preflight of a 20 GiB backup: %+v %v", got, err)
	}
}
