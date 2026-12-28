package helperipc

import (
	"errors"
	"io"
	"net"
	"reflect"
	"time"

	"scuro/internal/policy"
	"scuro/internal/vaultbackup"
)

// ErrNoVault is the one answer a caller other than root gets for a vault
// name that it cannot show, back up or restore to: no vault, another
// account's vault, a vault whose record cannot be read, or one whose storage
// is offline. The same name gets the same answer in each case, so the answer
// does not tell whether a vault of that name exists. Only a restore differs
// for a name with no vault, because it may make one.
var ErrNoVault = errors.New("vault: no vault with that name is available to this account")

// ValidateVaultRequest keeps the privileged streaming surface small. Owner is
// supplied by the daemon from peer credentials, never accepted from the CLI.
func ValidateVaultRequest(r Request) error {
	allowed := Request{Op: r.Op, Name: r.Name, Owner: r.Owner}
	if !policy.ValidName(r.Name) || r.Owner < 0 {
		return errors.New("vault: a valid original vault name is required")
	}
	switch r.Op {
	case OpVaultShow:
	case OpVaultBackup:
		if !vaultbackup.ValidRecipient(r.BackupRecipient) {
			return errors.New("vault: use a Scuro public recovery key")
		}
		allowed.BackupRecipient, allowed.ExpectedVaultID = r.BackupRecipient, r.ExpectedVaultID
	case OpVaultRestore:
		if err := vaultbackup.ValidateIdentity(r.BackupIdentity); err != nil {
			return err
		}
		allowed.BackupIdentity = r.BackupIdentity
	default:
		return errors.New("vault: unsupported operation")
	}
	if !reflect.DeepEqual(r, allowed) {
		return errors.New("vault: unexpected fields for this operation")
	}
	return nil
}

// VaultIdle is how long a vault transfer may stand still. Tests make it short.
var VaultIdle = 30 * time.Second

// VaultConn bounds idle transfers and total operation time, while allowing
// large disk copies to make steady progress without an arbitrary short timeout.
type VaultConn struct {
	net.Conn
	End time.Time
}

func NewVaultConn(c net.Conn) *VaultConn {
	return &VaultConn{Conn: c, End: time.Now().Add(6 * time.Hour)}
}
func (c *VaultConn) deadline() time.Time {
	d := time.Now().Add(VaultIdle)
	if c.End.Before(d) {
		return c.End
	}
	return d
}
func (c *VaultConn) Read(p []byte) (int, error) {
	c.Conn.SetReadDeadline(c.deadline())
	return c.Conn.Read(p)
}
func (c *VaultConn) Write(p []byte) (int, error) {
	c.Conn.SetWriteDeadline(c.deadline())
	return c.Conn.Write(p)
}

// Result reads the answer that ends a restore. Only the whole operation has a
// time limit here, because nothing arrives while the other side still takes
// the upload and writes the vault to its disk.
func (c *VaultConn) Result() io.Reader {
	c.Conn.SetReadDeadline(c.End)
	return c.Conn
}

// Abandon ends the wait of Result early: after an upload that broke off, the
// other side has VaultIdle to say why.
func (c *VaultConn) Abandon() {
	c.Conn.SetReadDeadline(time.Now().Add(VaultIdle))
}
