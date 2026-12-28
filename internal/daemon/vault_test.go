package daemon

import (
	"bytes"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"scuro/internal/helperipc"
	"scuro/internal/proto"
	"scuro/internal/vaultbackup"
)

type vaultStreamHelper struct {
	Helper
	vaults []helperipc.VaultInfo // in the opening reply
	open   func(helperipc.Request) (net.Conn, error)
}

func (h vaultStreamHelper) Open(r helperipc.Request) (net.Conn, *helperipc.Response, error) {
	c, err := h.open(r)
	return c, &helperipc.Response{Vaults: h.vaults}, err
}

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

// A large backup takes longer than a transfer may stand still, and the helper
// writes the vault to its disk before it answers.
func TestVaultRestoreOutlastsTheIdleLimit(t *testing.T) {
	old := helperipc.VaultIdle
	helperipc.VaultIdle = 200 * time.Millisecond
	t.Cleanup(func() { helperipc.VaultIdle = old })
	d, _ := newLife(t)
	key, _, _, err := vaultbackup.GenerateKeys()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key)
	restore := func(t *testing.T, helper func(*net.UnixConn)) (*net.UnixConn, func() helperipc.Response) {
		t.Helper()
		d.Helper = vaultStreamHelper{open: func(helperipc.Request) (net.Conn, error) {
			client, server := unixPair(t)
			go func() {
				defer server.Close()
				helper(server)
			}()
			return client, nil
		}}
		cli, srv := unixPair(t)
		done := make(chan struct{})
		go func() {
			d.vaultStream(srv, 1000, helperipc.Request{Op: helperipc.OpVaultRestore, Name: "project", BackupIdentity: bytes.Clone(key)})
			srv.Close()
			close(done)
		}()
		read := func() helperipc.Response {
			t.Helper()
			var resp helperipc.Response
			cli.SetReadDeadline(time.Now().Add(20 * time.Second))
			if err := proto.ReadMax(cli, TypeResponse, &resp, helperipc.MaxFrame); err != nil {
				t.Fatal(err)
			}
			return resp
		}
		t.Cleanup(func() { cli.Close(); <-done })
		if resp := read(); resp.Error != "" {
			t.Fatal(resp.Error)
		}
		return cli, read
	}

	t.Run("slow", func(t *testing.T) {
		cli, read := restore(t, func(c *net.UnixConn) {
			b, _ := io.ReadAll(c)
			time.Sleep(600 * time.Millisecond)
			reply := helperipc.Response{}
			if len(b) != 12 {
				reply.Error = "upload was incomplete"
			}
			proto.WriteMax(c, helperipc.TypeResponse, reply, helperipc.MaxFrame)
		})
		for range 12 {
			if _, err := cli.Write([]byte("x")); err != nil {
				t.Fatal(err)
			}
			time.Sleep(50 * time.Millisecond)
		}
		cli.CloseWrite()
		if resp := read(); resp.Error != "" {
			t.Fatal(resp.Error)
		}
	})
	t.Run("refused", func(t *testing.T) {
		cli, read := restore(t, func(c *net.UnixConn) {
			io.ReadFull(c, make([]byte, 1))
			proto.WriteMax(c, helperipc.TypeResponse, helperipc.Response{Error: "no space"}, helperipc.MaxFrame)
		})
		cli.SetWriteDeadline(time.Now().Add(20 * time.Second))
		for { // until the daemon stops taking the upload
			if _, err := cli.Write(make([]byte, 64<<10)); err != nil {
				break
			}
		}
		if resp := read(); resp.Error != "no space" {
			t.Fatalf("got %q", resp.Error)
		}
	})
	t.Run("stalled", func(t *testing.T) {
		cli, read := restore(t, func(c *net.UnixConn) {
			io.Copy(io.Discard, c)
			proto.WriteMax(c, helperipc.TypeResponse, helperipc.Response{Error: "the backup is incomplete"}, helperipc.MaxFrame)
		})
		cli.Write([]byte("x")) // and no more
		if resp := read(); resp.Error != "the backup is incomplete" {
			t.Fatalf("got %q", resp.Error)
		}
	})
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

// The vault that the helper names reaches the caller before the archive, and
// so does the ID that the caller asked for reach the helper.
func TestVaultBackupNamesItsVault(t *testing.T) {
	d, _ := newLife(t)
	key, recipient, _, err := vaultbackup.GenerateKeys()
	if err != nil {
		t.Fatal(err)
	}
	clear(key)
	asked := make(chan string, 1)
	d.Helper = vaultStreamHelper{vaults: []helperipc.VaultInfo{{Name: "project", ID: "VAULTID"}}, open: func(req helperipc.Request) (net.Conn, error) {
		asked <- req.ExpectedVaultID
		client, server := unixPair(t)
		go func() { server.Write([]byte("archive")); server.Close() }()
		return client, nil
	}}
	cli, srv := unixPair(t)
	go func() {
		d.vaultStream(srv, 1000, helperipc.Request{Op: helperipc.OpVaultBackup, Name: "project", BackupRecipient: recipient, ExpectedVaultID: "VAULTID"})
		srv.Close()
	}()
	var resp helperipc.Response
	if err := proto.ReadMax(cli, TypeResponse, &resp, helperipc.MaxFrame); err != nil || resp.Error != "" || len(resp.Vaults) != 1 || resp.Vaults[0].ID != "VAULTID" {
		t.Fatalf("%v %+v", err, resp)
	}
	if b, err := io.ReadAll(cli); err != nil || string(b) != "archive" {
		t.Fatalf("%q %v", b, err)
	}
	if id := <-asked; id != "VAULTID" {
		t.Fatalf("the helper was asked for %q", id)
	}
}
