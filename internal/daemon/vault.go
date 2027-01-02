package daemon

import (
	"errors"
	"io"
	"net"

	"scuro/internal/helperipc"
	"scuro/internal/proto"
)

func (d *Daemon) vaultStream(conn net.Conn, uid int, req helperipc.Request) {
	defer clear(req.BackupIdentity)
	c := helperipc.NewVaultConn(conn)
	fail := func(err error) {
		proto.WriteMax(c, TypeResponse, helperipc.Response{Error: err.Error()}, helperipc.MaxFrame)
	}
	req.Owner = uid // never delegate a CLI-supplied uid
	if err := helperipc.ValidateVaultRequest(req); err != nil {
		fail(err)
		return
	}
	st, ok := d.Helper.(Streamer)
	if !ok {
		fail(errors.New("the installed helper does not support vault transfers. Update the installation"))
		return
	}
	// Protect a saved VM's namespace as well as the vault itself. The helper
	// atomically reserves this name before Open succeeds.
	d.mu.Lock()
	if sv, ok := d.saved().Get(req.Name); ok && uid != 0 && sv.Owner != uid {
		d.mu.Unlock()
		if req.Op == helperipc.OpVaultBackup {
			// The same answer as for a vault that is not there.
			fail(helperipc.ErrNoVault)
		} else {
			fail(errors.New("vault: this VM name belongs to another user"))
		}
		return
	}
	g, opened, err := st.Open(req)
	d.mu.Unlock()
	if err != nil {
		fail(err)
		return
	}
	defer g.Close()
	// The opening reply of a backup names the vault that follows.
	if err := proto.WriteMax(c, TypeResponse, helperipc.Response{Vaults: opened.Vaults}, helperipc.MaxFrame); err != nil {
		return
	}
	gc := helperipc.NewVaultConn(g)
	if req.Op == helperipc.OpVaultBackup {
		io.Copy(c, gc)
		return
	}
	answer := gc.Result()
	done := make(chan struct{})
	go func() {
		defer close(done)
		if _, err := io.Copy(gc, c); err != nil {
			// The helper refuses the part it has, or it already said why it
			// stopped reading.
			gc.Abandon()
		}
		if half, ok := g.(interface{ CloseWrite() error }); ok {
			half.CloseWrite()
		} else {
			g.Close()
		}
	}()
	// Helper and daemon frames use different type bytes. Translate the final
	// completion response rather than relaying it as archive data.
	var result helperipc.Response
	if err := proto.ReadMax(answer, helperipc.TypeResponse, &result, helperipc.MaxFrame); err != nil {
		result.Error = "vault: cannot confirm that the restore is complete. Check it with scuro vault show " + req.Name + " before the next try"
	}
	proto.WriteMax(c, TypeResponse, result, helperipc.MaxFrame)
	g.Close()
	conn.Close()
	<-done
}

func (d *Daemon) vaultShow(uid int, name string) helperipc.Response {
	resp, err := d.Helper.Do(helperipc.Request{Op: helperipc.OpVaultShow, Name: name, Owner: uid})
	if err != nil {
		return helperipc.Response{Error: err.Error()}
	}
	if resp.Error != "" {
		return *resp
	}
	if len(resp.Vaults) == 1 && resp.Vaults[0].InUse && d.Stats != nil {
		if v, ok := d.VMs.ByName(name); ok && (uid == 0 || v.Owner == uid) {
			if stats, err := d.Stats(name); err == nil && stats != nil {
				resp.Vaults[0].UsedMiB, resp.Vaults[0].TotalMiB = stats.VaultUsed, stats.VaultTotal
			}
		}
	}
	return *resp
}
