//go:build !linux

package vsock

import (
	"errors"
	"fmt"
	"net"
	"time"
)

var errNoVsock = fmt.Errorf("vsock: guest sockets need Linux: %w", errors.ErrUnsupported)

type noHost struct{}

// NewHost returns a transport that reaches no guest and identifies none.
func NewHost() Host { return noHost{} }

func (noHost) Listen(uint32) (net.Listener, error)                  { return nil, errNoVsock }
func (noHost) Dial(uint32, uint32, time.Duration) (net.Conn, error) { return nil, errNoVsock }
func (noHost) PeerCID(net.Conn) (uint32, bool)                      { return 0, false }

// Dial connects to no one.
func Dial(uint32, uint32, time.Duration) (net.Conn, error) { return nil, errNoVsock }
