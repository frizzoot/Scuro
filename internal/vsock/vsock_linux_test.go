package vsock

import (
	"io"
	"testing"
	"time"
)

// TestLoopback needs the vsock_loopback kernel module; it is skipped
// where vsock is unavailable.
func TestLoopback(t *testing.T) {
	l, err := Listen(CIDLocal, 0xFFFFFFFF) // VMADDR_PORT_ANY
	if err != nil {
		t.Skipf("vsock unavailable: %v", err)
	}
	defer l.Close()
	port := l.Addr().(Addr).Port

	done := make(chan error, 1)
	go func() {
		c, err := l.Accept()
		if err != nil {
			done <- err
			return
		}
		defer c.Close()
		_, err = io.Copy(c, c)
		done <- err
	}()

	c, err := Dial(CIDLocal, port, 2*time.Second)
	if err != nil {
		t.Skipf("vsock loopback dial failed: %v", err)
	}
	defer c.Close()
	if c.PeerCID() != CIDLocal {
		t.Errorf("peer CID %d", c.PeerCID())
	}
	c.SetDeadline(time.Now().Add(2 * time.Second))
	c.Write([]byte("ping"))
	c.CloseWrite()
	got, err := io.ReadAll(c)
	if err != nil || string(got) != "ping" {
		t.Fatalf("echo got %q, %v", got, err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
