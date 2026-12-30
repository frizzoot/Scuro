package vsock

import (
	"net"
	"testing"
)

func TestHostPeerCID(t *testing.T) {
	host := NewHost()
	c, peer := net.Pipe()
	defer c.Close()
	defer peer.Close()
	if _, ok := host.PeerCID(c); ok {
		t.Fatal("ordinary connection accepted as a guest")
	}
	conn := &Conn{remote: Addr{CID: 42}}
	if cid, ok := host.PeerCID(conn); !ok || cid != 42 {
		t.Fatalf("got %d, %v", cid, ok)
	}
}
