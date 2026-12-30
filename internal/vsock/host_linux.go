package vsock

import (
	"net"
	"time"
)

type linuxHost struct{}

// NewHost uses the kernel's AF_VSOCK namespace for the router.
func NewHost() Host { return linuxHost{} }

func (linuxHost) Listen(port uint32) (net.Listener, error) {
	l, err := Listen(CIDAny, port)
	if err != nil {
		return nil, err
	}
	return l, nil
}

func (linuxHost) Dial(cid, port uint32, timeout time.Duration) (net.Conn, error) {
	c, err := Dial(cid, port, timeout)
	if err != nil {
		return nil, err
	}
	return c, nil
}

func (linuxHost) PeerCID(c net.Conn) (uint32, bool) {
	vc, ok := c.(*Conn)
	if !ok || vc == nil {
		return 0, false
	}
	return vc.PeerCID(), true
}
