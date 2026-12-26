// Package sdnotify tells systemd that a service of Type=notify is ready, so
// that systemctl start and restart return only once its socket accepts
// connections, and units ordered after it start only then.
package sdnotify

import (
	"fmt"
	"net"
	"os"
)

// Ready sends READY=1 to the socket systemd names in NOTIFY_SOCKET, then
// removes the variable so no child process sees it. It does nothing for a
// process systemd did not start as a notify service.
func Ready() error {
	addr := os.Getenv("NOTIFY_SOCKET")
	if addr == "" {
		return nil
	}
	defer os.Unsetenv("NOTIFY_SOCKET")
	if addr[0] != '/' && addr[0] != '@' {
		return fmt.Errorf("NOTIFY_SOCKET is %q, not an absolute path or an abstract socket", addr)
	}
	// Go names an abstract socket with a leading "@", as systemd does.
	c, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: addr, Net: "unixgram"})
	if err != nil {
		return err
	}
	defer c.Close()
	_, err = c.Write([]byte("READY=1"))
	return err
}
