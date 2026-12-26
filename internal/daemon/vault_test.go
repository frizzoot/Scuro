package daemon

import (
	"io"
	"net"
	"strings"
	"testing"

	"scuro/internal/helperipc"
	"scuro/internal/proto"
	"scuro/internal/vaultbackup"
)

type vaultStreamHelper struct {
	Helper
	open func(helperipc.Request) (net.Conn, error)
}

func (h vaultStreamHelper) Open(r helperipc.Request) (net.Conn, error) { return h.open(r) }

func TestVaultStreamUsesPeerOwnerAndPreservesHalfClose(t *testing.T) {
	d, _ := newLife(t)
	key, _, _, err := vaultbackup.GenerateKeys()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key)
	observed := make(chan helperipc.Request, 1)
	d.Helper = vaultStreamHelper{open: func(req helperipc.Request) (net.Conn, error) {
		copyReq := req
		copyReq.BackupIdentity = append([]byte(nil), req.BackupIdentity...)
		observed <- copyReq
		client, server := unixPair(t)
		go func() {
			defer server.Close()
			b, err := io.ReadAll(server)
			reply := helperipc.Response{}
			if err != nil || string(b) != "backup-data" {
				reply.Error = "upload was incomplete"
			}
			proto.WriteMax(server, helperipc.TypeResponse, reply, helperipc.MaxFrame)
		}()
		return client, nil
	}}
	cli, srv := unixPair(t)
	done := make(chan struct{})
	go func() {
		d.vaultStream(srv, 1000, helperipc.Request{Op: helperipc.OpVaultRestore, Name: "project", Owner: 0, BackupIdentity: key})
		srv.Close()
		close(done)
	}()
	var resp helperipc.Response
	if err := proto.ReadMax(cli, TypeResponse, &resp, helperipc.MaxFrame); err != nil || resp.Error != "" {
		t.Fatalf("initial response %v %s", err, resp.Error)
	}
	cli.Write([]byte("backup-data"))
	cli.CloseWrite()
	if err := proto.ReadMax(cli, TypeResponse, &resp, helperipc.MaxFrame); err != nil || resp.Error != "" {
		t.Fatalf("completion response %v %s", err, resp.Error)
	}
	<-done
	got := <-observed
	defer clear(got.BackupIdentity)
	if got.Owner != 1000 || got.Name != "project" {
		t.Fatal("caller-supplied uid reached helper")
	}
}

func TestVaultRestoreProtectsSavedVMNamespace(t *testing.T) {
	d, h := newLife(t)
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStart, Policy: pol, Image: "base"}))
	opened := false
	d.Helper = vaultStreamHelper{Helper: h, open: func(helperipc.Request) (net.Conn, error) { opened = true; return nil, nil }}
	cli, srv := unixPair(t)
	key, _, _, err := vaultbackup.GenerateKeys()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key)
	go d.vaultStream(srv, 1001, helperipc.Request{Op: helperipc.OpVaultRestore, Name: "demo", BackupIdentity: key})
	var resp helperipc.Response
	if err := proto.ReadMax(cli, TypeResponse, &resp, helperipc.MaxFrame); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(resp.Error, "another user") || opened {
		t.Fatal("another user's VM namespace reached restore helper")
	}
}

// A backup of a name whose saved VM is another account's gets the same
// answer as a backup of a name that has no vault, and the helper is never
// opened for it.
func TestVaultBackupHidesOtherUsersSavedVM(t *testing.T) {
	_, recipient, _, err := vaultbackup.GenerateKeys()
	if err != nil {
		t.Fatal(err)
	}
	backup := func(withSaved bool) (string, int) {
		d, h := newLife(t)
		if withSaved {
			must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStart, Policy: pol, Image: "base"}))
		}
		opens := 0
		d.Helper = vaultStreamHelper{Helper: h, open: func(helperipc.Request) (net.Conn, error) {
			opens++
			return nil, helperipc.ErrNoVault
		}}
		cli, srv := unixPair(t)
		go d.vaultStream(srv, 1001, helperipc.Request{Op: helperipc.OpVaultBackup, Name: "demo", BackupRecipient: recipient})
		var resp helperipc.Response
		if err := proto.ReadMax(cli, TypeResponse, &resp, helperipc.MaxFrame); err != nil {
			t.Fatal(err)
		}
		return resp.Error, opens
	}
	foreign, foreignOpens := backup(true)
	absent, _ := backup(false)
	if foreign != absent || foreign != helperipc.ErrNoVault.Error() {
		t.Errorf("another user's saved VM: %q, no vault: %q", foreign, absent)
	}
	if foreignOpens != 0 {
		t.Error("another user's saved VM name reached the helper")
	}
}
