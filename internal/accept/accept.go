// Package accept takes connections for the services that must not end because
// one connection could not be accepted. A client that is gone again, a signal,
// or a moment without a free file descriptor says nothing about the listener,
// and a daemon or helper that stopped for it would take every VM along.
package accept

import (
	"errors"
	"net"
	"slices"
	"syscall"
	"time"
)

const (
	firstPause = 5 * time.Millisecond
	maxPause   = time.Second

	// atOnce is how many connections in a row may be gone before they are
	// accepted without a pause.
	atOnce = 64
)

// gone are the errors of one connection whose client has given it up. They say
// nothing about the next one, and a client that does this on purpose must not
// make the others wait.
var gone = []error{syscall.ECONNABORTED, syscall.ECONNRESET, syscall.ENOTCONN, syscall.EPROTO}

// passing are the errors that a later accept can do without.
var passing = []error{
	syscall.EINTR, syscall.EAGAIN, syscall.EMFILE, syscall.ENFILE, syscall.ENOBUFS, syscall.ENOMEM,
}

// Next returns the next connection. It waits and tries again after an error
// that passes, and calls warn (which may be nil) for the first one in a row.
// Any other error, a closed listener included, is returned.
func Next(l net.Listener, warn func(error)) (net.Conn, error) {
	pause, lost, warned := firstPause, 0, false
	for {
		c, err := l.Accept()
		if err == nil {
			return c, nil
		}
		wait := pause
		switch {
		case isOne(err, gone):
			if lost++; lost%atOnce != 0 {
				continue
			}
			wait = firstPause
		case passes(err):
			pause = min(2*pause, maxPause)
		default:
			return nil, err
		}
		if !warned && warn != nil {
			warned = true
			warn(err)
		}
		time.Sleep(wait)
	}
}

func passes(err error) bool {
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return true
	}
	return isOne(err, passing)
}

func isOne(err error, list []error) bool {
	return slices.ContainsFunc(list, func(e error) bool { return errors.Is(err, e) })
}
