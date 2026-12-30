package vsock

import (
	"net"
	"time"
)

// Host binds the router to a hypervisor's guest transport. PeerCID must
// identify a connection from trusted host metadata, never guest-supplied
// bytes. Unknown connections must return ok=false.
type Host interface {
	Listen(port uint32) (net.Listener, error)
	Dial(cid, port uint32, timeout time.Duration) (net.Conn, error)
	PeerCID(net.Conn) (cid uint32, ok bool)
}
