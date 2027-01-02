//go:build !linux

package helper

import (
	"errors"
	"fmt"
	"net"
	"time"
)

func dialVM(path string, _ int, _ time.Duration) (*net.UnixConn, error) {
	return nil, fmt.Errorf("%s: the account behind a socket is only known on Linux: %w", path, errors.ErrUnsupported)
}
