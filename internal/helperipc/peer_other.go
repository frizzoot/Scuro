//go:build !linux

package helperipc

import (
	"errors"
	"fmt"
	"net"
)

// PeerUID always fails here, so a service that asks for it serves no one.
func PeerUID(*net.UnixConn) (int, error) {
	return -1, fmt.Errorf("the account at the other end of a socket is only known on Linux: %w", errors.ErrUnsupported)
}
