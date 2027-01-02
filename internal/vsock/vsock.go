// Package vsock provides AF_VSOCK stream sockets using only the standard
// library. Sockets are non-blocking and registered with Go's runtime poller
// through os.File, so deadlines and goroutine scheduling work as they do for
// TCP.
//
// The peer CID of an accepted connection is assigned by the hypervisor and
// cannot be chosen by the guest, which is what makes it usable as the VM's
// identity on the host.
package vsock

import "fmt"

// Well-known CIDs.
const (
	// CIDAny binds on every local CID.
	CIDAny = 0xFFFFFFFF
	// CIDHost is the host as seen from a guest.
	CIDHost = 2
	// CIDLocal is the loopback CID (needs the vsock_loopback module).
	CIDLocal = 1
)

// Addr is a vsock address.
type Addr struct {
	CID  uint32
	Port uint32
}

func (a Addr) Network() string { return "vsock" }
func (a Addr) String() string  { return fmt.Sprintf("vsock:%d:%d", a.CID, a.Port) }
