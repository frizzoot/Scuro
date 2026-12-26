package cli

import (
	"bytes"
	"io"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"scuro/internal/app"
	"scuro/internal/daemon"
	"scuro/internal/helperipc"
	"scuro/internal/proto"
	"scuro/internal/vaultbackup"
	"scuro/internal/vaultformat"
)

func cliVaultFixture(t *testing.T) ([]byte, string, string) {
	t.Helper()
	keys := filepath.Join(t.TempDir(), "keys")
	if _, err := app.WriteVaultKeys(keys); err != nil {
		t.Fatal(err)
	}
	pub, err := os.ReadFile(filepath.Join(keys, "recipient.pub"))
	if err != nil {
		t.Fatal(err)
	}
	disk := make([]byte, 16<<20)
	header, err := (vaultformat.Header{Kind: vaultformat.KindSealed, Blob: []byte("sealed")}).Encode()
	if err != nil {
		t.Fatal(err)
	}
	copy(disk, header)
	var out bytes.Buffer
	_, err = vaultbackup.Write(&out, bytes.NewReader(disk), vaultbackup.Manifest{Version: vaultbackup.Version, Name: "project", MiB: 16}, []vaultbackup.StateFile{{Name: "tpm2-00.permall", Data: []byte("private-state")}}, string(pub))
	if err != nil {
		t.Fatal(err)
	}
	return out.Bytes(), filepath.Join(keys, "identity.key"), filepath.Join(keys, "recipient.pub")
}

// vaultCLIBackend answers each daemon request with fn. The list that looks up
// a VM operand (a label or a hostname) is answered with no VMs, so a hostname
// goes through as typed; use vmCLIBackend to list VMs.
func vaultCLIBackend(t *testing.T, fn func(net.Conn, helperipc.Request)) {
	t.Helper()
	vmCLIBackend(t, nil, fn)
}

// vmCLIBackend is vaultCLIBackend with vms as the answer to the VM lookup.
func vmCLIBackend(t *testing.T, vms []helperipc.VMInfo, fn func(net.Conn, helperipc.Request)) {
	t.Helper()
	l, err := net.Listen("unix", filepath.Join(t.TempDir(), "cli.sock"))
	if err != nil {
		t.Fatal(err)
	}
	previous := app.DaemonSocket
	app.DaemonSocket = l.Addr().String()
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			func() {
				defer c.Close()
				c.SetDeadline(time.Now().Add(5 * time.Second))
				var req helperipc.Request
				if proto.ReadMax(c, daemon.TypeRequest, &req, helperipc.MaxFrame) == nil {
					defer clear(req.BackupIdentity)
					if reflect.DeepEqual(req, helperipc.Request{Op: helperipc.OpList, All: true}) {
						proto.WriteMax(c, daemon.TypeResponse, helperipc.Response{VMs: vms}, helperipc.MaxFrame)
						return
					}
					fn(c, req)
				}
			}()
		}
	}()
	t.Cleanup(func() { l.Close(); <-done; app.DaemonSocket = previous })
}

func TestVaultCLIBackupVerifyRestore(t *testing.T) {
	archive, key, pub := cliVaultFixture(t)
	recipient, err := os.ReadFile(pub)
	if err != nil {
		t.Fatal(err)
	}
	received := make(chan string, 4)
	vaultCLIBackend(t, func(c net.Conn, req helperipc.Request) {
		if err := proto.WriteMax(c, daemon.TypeResponse, helperipc.Response{}, helperipc.MaxFrame); err != nil {
			return
		}
		switch req.Op {
		case helperipc.OpVaultBackup:
			if req.Name != "project" || req.BackupRecipient != string(recipient) || len(req.BackupIdentity) != 0 {
				t.Error("bad backup request")
			}
			c.Write(archive)
			received <- "backup"
		case helperipc.OpVaultRestore:
			data, err := io.ReadAll(c)
			if err != nil || !bytes.Equal(data, archive) || req.Name != "project" || len(req.BackupIdentity) == 0 {
				t.Error("incomplete restore upload")
			}
			proto.WriteMax(c, daemon.TypeResponse, helperipc.Response{}, helperipc.MaxFrame)
			received <- "restore"
		default:
			t.Error("unexpected CLI operation")
		}
	})
	dest := filepath.Join(t.TempDir(), "backup.scuro")
	var out, errb bytes.Buffer
	if code := vaultCmd([]string{"backup", "-recipient-file", pub, "-o", dest, "project"}, &out, &errb); code != 0 {
		t.Fatal(errb.String())
	}
	if <-received != "backup" {
		t.Fatal("backup not requested")
	}
	st, err := os.Stat(dest)
	if err != nil || st.Mode().Perm() != 0600 {
		t.Fatal("backup not private")
	}
	if code := vaultCmd([]string{"verify", "-identity", key, dest}, &out, &errb); code != 0 {
		t.Fatal(errb.String())
	}
	if !strings.Contains(out.String(), "Unlocking was not checked") {
		t.Fatal("verification overstated its guarantee")
	}
	if code := vaultCmd([]string{"restore", "-identity", key, "project", dest}, &out, &errb); code != 0 {
		t.Fatal(errb.String())
	}
	if <-received != "restore" {
		t.Fatal("restore not requested")
	}
	if strings.Contains(out.String(), "scuro-vault-identity-v1") || strings.Contains(out.String(), "private-state") || strings.Contains(errb.String(), "scuro-vault-identity-v1") {
		t.Fatal("CLI exposed key material")
	}
	// A completed backup cannot be replaced, including by a concurrent publication.
	if _, err := app.BackupVaultFile("project", pub, dest); err == nil {
		t.Fatal("existing backup overwritten")
	}
}

func TestVaultCLIInterruptedBackupLeavesNoFile(t *testing.T) {
	archive, _, pub := cliVaultFixture(t)
	vaultCLIBackend(t, func(c net.Conn, req helperipc.Request) {
		proto.WriteMax(c, daemon.TypeResponse, helperipc.Response{}, helperipc.MaxFrame)
		c.Write(archive[:len(archive)-1])
	})
	dir := t.TempDir()
	dest := filepath.Join(dir, "backup.scuro")
	if _, err := app.BackupVaultFile("project", pub, dest); err == nil {
		t.Fatal("interrupted backup was published")
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 0 {
		t.Fatal("failed backup left private temporary data")
	}
}

func TestVaultDetailsDoNotClaimUnlockOrInventRequirements(t *testing.T) {
	var b bytes.Buffer
	app.WriteVaultDetails(&b, helperipc.VaultInfo{Name: "project", MiB: 64, Mode: helperipc.VaultSealed})
	if !strings.Contains(b.String(), "Unlock      Unchecked") || !strings.Contains(b.String(), "Boot        Unknown") {
		t.Fatal("stopped legacy details overclaimed readiness")
	}
}

func TestVaultDetailsAreAlignedRows(t *testing.T) {
	var b bytes.Buffer
	app.WriteVaultDetails(&b, helperipc.VaultInfo{Name: "project", MiB: 64, Mode: helperipc.VaultSealed, OwnerUID: 0, Busy: true,
		Boot: &vaultbackup.Boot{Image: "base", ManifestDigest: "sha256:" + strings.Repeat("a", 64), Cmdline: "quiet"}})
	for _, line := range strings.Split(strings.TrimSpace(b.String()), "\n") {
		col := len("Boot Options") + 2
		if len(line) <= col || line[col-2:col] != "  " || line[col] == ' ' {
			t.Errorf("value not in the common column %d: %q", col, line)
		}
	}
	for _, want := range []string{"Name          project\n", "Operation     Backup or restore\n", "Image         base\n"} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("missing %q in\n%s", want, b.String())
		}
	}
}
