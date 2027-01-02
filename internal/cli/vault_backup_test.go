package cli

import (
	"bytes"
	"context"
	"errors"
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
	return cliVaultArchive(t, vaultbackup.Manifest{Version: vaultbackup.Version, Name: "project", MiB: 16})
}

func cliVaultArchive(t *testing.T, m vaultbackup.Manifest) ([]byte, string, string) {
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
	_, err = vaultbackup.Write(&out, bytes.NewReader(disk), m, []vaultbackup.StateFile{{Name: "tpm2-00.permall", Data: []byte("private-state")}}, string(pub))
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
	if !strings.Contains(out.String(), "Not checked: if the vault opens") {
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
	if _, err := app.BackupVaultFile(context.Background(), app.VaultBackup{Name: "project", RecipientFile: pub, File: dest}); err == nil {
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
	if _, err := app.BackupVaultFile(context.Background(), app.VaultBackup{Name: "project", RecipientFile: pub, File: dest}); err == nil {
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

// The image build comes from the archive itself, never from a second question
// about a vault of that name.
func TestVaultBackupWithImage(t *testing.T) {
	boot := &vaultbackup.Boot{Image: "debian", ManifestDigest: "sha256:" + hexOf("a"), Cmdline: "ro"}
	archive, _, pub := cliVaultArchive(t, vaultbackup.Manifest{Version: vaultbackup.Version, Name: "project", MiB: 16, Boot: boot})
	id := idOf("VAULT")
	vaultCLIBackend(t, func(c net.Conn, req helperipc.Request) {
		if req.Op != helperipc.OpVaultBackup || req.ExpectedVaultID != id {
			t.Errorf("unexpected request %s %q", req.Op, req.ExpectedVaultID)
			return
		}
		proto.WriteMax(c, daemon.TypeResponse, helperipc.Response{Vaults: []helperipc.VaultInfo{{Name: "project", ID: id}}}, helperipc.MaxFrame)
		c.Write(archive)
	})
	was := saveImageBuild
	defer func() { saveImageBuild = was }()
	var imageErr error
	saveImageBuild = func(_ context.Context, image, digest, _ string) error {
		if image != boot.Image || digest != boot.ManifestDigest {
			t.Errorf("saved %s %s", image, digest)
		}
		return imageErr
	}
	dir := t.TempDir()
	backup := func(file string, more ...string) (int, string, string) {
		var out, errb bytes.Buffer
		args := append([]string{"backup", "-recipient-file", pub, "-o", filepath.Join(dir, file), "-id", id, "-with-image"}, more...)
		code := vaultCmd(append(args, "project"), &out, &errb)
		return code, out.String(), errb.String()
	}
	if code, out, errs := backup("a"); code != 0 || !strings.Contains(out, "Saved the image build to") || errs != "" {
		t.Fatalf("%d %s %s", code, out, errs)
	}
	imageErr = errors.New("no such build")
	code, out, errs := backup("b", "-json")
	if code != 1 || !strings.Contains(out, `"outcome": "partial"`) || strings.Contains(out, "image_file") || !strings.Contains(errs, "The vault backup is complete") {
		t.Fatalf("%d %s %s", code, out, errs)
	}
	if _, err := os.Stat(filepath.Join(dir, "b")); err != nil {
		t.Fatal("the finished backup was not kept")
	}
	// A taken image file is known before the copy.
	os.WriteFile(filepath.Join(dir, "c.image"), nil, 0o600)
	if code, _, errs := backup("c"); code != 1 || !strings.Contains(errs, "already exists") {
		t.Fatalf("%d %s", code, errs)
	}
	if _, err := os.Stat(filepath.Join(dir, "c")); !os.IsNotExist(err) {
		t.Fatal("a backup was made")
	}
}

func TestVaultBackupNeedsTheVaultThatWasAskedFor(t *testing.T) {
	archive, _, pub := cliVaultFixture(t)
	dir := t.TempDir()
	reply := helperipc.Response{}
	vaultCLIBackend(t, func(c net.Conn, _ helperipc.Request) {
		proto.WriteMax(c, daemon.TypeResponse, reply, helperipc.MaxFrame)
		c.Write(archive)
	})
	for _, vaults := range [][]helperipc.VaultInfo{nil, {{Name: "project", ID: "OTHER"}}, {{Name: "other", ID: "MINE"}}} {
		reply.Vaults = vaults
		if _, err := app.BackupVaultFile(context.Background(), app.VaultBackup{Name: "project", VaultID: "MINE", RecipientFile: pub, File: filepath.Join(dir, "x")}); err == nil {
			t.Fatalf("%+v was accepted", vaults)
		}
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Fatal("a refused backup left a file")
	}
}

func TestVaultBackupCanceledLeavesNoFile(t *testing.T) {
	archive, _, pub := cliVaultFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	vaultCLIBackend(t, func(c net.Conn, _ helperipc.Request) {
		proto.WriteMax(c, daemon.TypeResponse, helperipc.Response{}, helperipc.MaxFrame)
		c.Write(archive[:len(archive)/2])
		cancel()
		io.Copy(io.Discard, c) // until the command closes the connection
	})
	dir := t.TempDir()
	_, err := app.BackupVaultFile(ctx, app.VaultBackup{Name: "project", RecipientFile: pub, File: filepath.Join(dir, "x")})
	if err == nil || !strings.Contains(err.Error(), "cancelled") {
		t.Fatal(err)
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Fatal("a canceled backup left a file")
	}
}

// After a restore, the command for the vault upgrade names a policy file only
// if no saved VM has the policy.
func TestVaultUpgradeCommand(t *testing.T) {
	scriptedDaemonLists(t, func(helperipc.Request) helperipc.Response {
		return helperipc.Response{VMs: []helperipc.VMInfo{{Name: "db"}}}
	}, true)
	for name, want := range map[string]string{
		"db":  "scuro vault upgrade db",
		"web": "scuro vault upgrade -policy FILE web",
	} {
		if got := vaultUpgradeCommand(name); got != want {
			t.Errorf("%s: %q, want %q", name, got, want)
		}
	}
}
