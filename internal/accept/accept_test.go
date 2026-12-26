package accept

import (
	"errors"
	"net"
	"os"
	"slices"
	"syscall"
	"testing"
	"time"
)

// script is a listener that returns its errors one by one, then a connection.
type script struct {
	errs []error
	n    int
}

func (s *script) Accept() (net.Conn, error) {
	s.n++
	if s.n <= len(s.errs) {
		return nil, s.errs[s.n-1]
	}
	c, _ := net.Pipe()
	return c, nil
}
func (*script) Close() error   { return nil }
func (*script) Addr() net.Addr { return nil }

func TestNextGoesOnAfterAPassingError(t *testing.T) {
	for _, e := range []error{syscall.EMFILE, syscall.ENFILE, syscall.EINTR, os.ErrDeadlineExceeded} {
		l, warned := &script{errs: []error{os.NewSyscallError("accept4", e), e}}, 0
		c, err := Next(l, func(error) { warned++ })
		if err != nil || c == nil {
			t.Fatalf("%v ended the listener: %v", e, err)
		}
		if warned != 1 || l.n != 3 {
			t.Errorf("%v: %d warnings, %d accepts", e, warned, l.n)
		}
	}
}

func TestNextDoesNotWaitForConnectionsThatAreGone(t *testing.T) {
	for _, e := range []error{syscall.ECONNABORTED, syscall.ECONNRESET, syscall.ENOTCONN} {
		l, warned := &script{errs: slices.Repeat([]error{os.NewSyscallError("accept4", e)}, atOnce-1)}, 0
		if c, err := Next(l, func(error) { warned++ }); err != nil || c == nil || warned != 0 {
			t.Errorf("%v: %v, %d warnings", e, err, warned)
		}
		// More of them in a row get a short pause, so that a listener that only
		// fails does not take a processor.
		l, warned = &script{errs: slices.Repeat([]error{e}, 3*atOnce)}, 0
		start := time.Now()
		if c, err := Next(l, func(error) { warned++ }); err != nil || c == nil || warned != 1 || time.Since(start) < 3*firstPause {
			t.Errorf("%v: %v, %d warnings, %v", e, err, warned, time.Since(start))
		}
	}
}

func TestNextReturnsALastingError(t *testing.T) {
	for _, e := range []error{net.ErrClosed, syscall.EBADF, errors.New("broken")} {
		l := &script{errs: []error{e}}
		if _, err := Next(l, nil); !errors.Is(err, e) || l.n != 1 {
			t.Errorf("%v: got %v after %d accepts", e, err, l.n)
		}
	}
}
