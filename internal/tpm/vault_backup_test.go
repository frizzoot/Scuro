package tpm

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"

	"scuro/internal/vaultbackup"
	"scuro/internal/vaultformat"
)

func TestVaultBackupRestoresSealedKeyOnlyForOriginalBoot(t *testing.T) {
	state := t.TempDir()
	tp, stop := swtpmStopped(t, state)
	measure := func(tp *TPM, boot string) {
		t.Helper()
		if err := tp.Extend(14, Event{"boot", boot}.Digest()); err != nil {
			t.Fatal(err)
		}
	}
	measure(tp, "original")
	secret := bytes.Repeat([]byte{0x47}, 64)
	blob, err := tp.Seal(14, secret)
	if err != nil {
		t.Fatal(err)
	}
	stop()
	identity, recipient, _, err := vaultbackup.GenerateKeys()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(identity)
	persistent, err := os.ReadFile(filepath.Join(state, "tpm2-00.permall"))
	if err != nil {
		t.Fatal(err)
	}
	defer clear(persistent)
	disk := make([]byte, 16<<20)
	header, err := (vaultformat.Header{Kind: vaultformat.KindSealed, Blob: blob}).Encode()
	if err != nil {
		t.Fatal(err)
	}
	copy(disk, header)
	var archive bytes.Buffer
	if _, err := vaultbackup.Write(&archive, bytes.NewReader(disk), vaultbackup.Manifest{Version: vaultbackup.Version, Name: "project", MiB: 16}, []vaultbackup.StateFile{{Name: "tpm2-00.permall", Data: persistent}}, recipient); err != nil {
		t.Fatal(err)
	}
	_, files, err := vaultbackup.Read(&archive, io.Discard, identity)
	if err != nil {
		t.Fatal(err)
	}
	defer vaultbackup.ClearState(files)
	restored := t.TempDir()
	for _, f := range files {
		if err := os.WriteFile(filepath.Join(restored, f.Name), f.Data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	again, stopAgain := swtpmStopped(t, restored)
	measure(again, "original")
	got, err := again.Unseal(14, blob)
	if err != nil || !bytes.Equal(got, secret) {
		t.Fatal("restored TPM could not unseal original vault key", err)
	}
	clear(got)
	stopAgain()
	changed := swtpmIn(t, restored)
	measure(changed, "changed")
	if _, err := changed.Unseal(14, blob); !errors.Is(err, ErrLocked) {
		t.Fatal("backup restore weakened the original boot binding", err)
	}
}
