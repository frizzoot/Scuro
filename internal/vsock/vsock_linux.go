// Package vsock provides AF_VSOCK stream sockets using only the standard
// library. Sockets are non-blocking and registered with Go's runtime poller
// through os.File, so deadlines and goroutine scheduling work as they do for
// TCP.
//
// The peer CID of an accepted connection is assigned by the hypervisor and
// cannot be chosen by the guest, which is what makes it usable as the VM's
// identity on the host.
package vsock

import (
	"errors"
	"fmt"
	"net"
	"os"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"
)

const (
	afVsock = 40 // AF_VSOCK

	// CIDAny binds on every local CID.
	CIDAny = 0xFFFFFFFF
	// CIDHost is the host as seen from a guest.
	CIDHost = 2
	// CIDLocal is the loopback CID (needs the vsock_loopback module).
	CIDLocal = 1
)

// sockaddrVM mirrors struct sockaddr_vm from <linux/vm_sockets.h>.
type sockaddrVM struct {
	Family    uint16
	Reserved1 uint16
	Port      uint32
	CID       uint32
	Flags     uint8
	Zero      [3]uint8
}

// Addr is a vsock address.
type Addr struct {
	CID  uint32
	Port uint32
}

func (a Addr) Network() string { return "vsock" }
func (a Addr) String() string  { return fmt.Sprintf("vsock:%d:%d", a.CID, a.Port) }

func socket() (int, error) {
	fd, err := syscall.Socket(afVsock, syscall.SOCK_STREAM|syscall.SOCK_NONBLOCK|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return -1, os.NewSyscallError("socket", err)
	}
	return fd, nil
}

func sockcall(trap uintptr, fd int, sa *sockaddrVM) error {
	_, _, e := syscall.Syscall(trap, uintptr(fd), uintptr(unsafe.Pointer(sa)), unsafe.Sizeof(*sa))
	if e != 0 {
		return e
	}
	return nil
}

func getname(trap uintptr, fd int) (Addr, error) {
	var sa sockaddrVM
	l := uint32(unsafe.Sizeof(sa))
	_, _, e := syscall.Syscall(trap, uintptr(fd), uintptr(unsafe.Pointer(&sa)), uintptr(unsafe.Pointer(&l)))
	if e != 0 {
		return Addr{}, e
	}
	if sa.Family != afVsock {
		return Addr{}, errors.New("vsock: not a vsock socket")
	}
	return Addr{CID: sa.CID, Port: sa.Port}, nil
}

// Listener accepts vsock connections.
type Listener struct {
	f      *os.File
	addr   Addr
	closed atomic.Bool
}

// Listen binds a stream listener on (cid, port). Use CIDAny on the host.
func Listen(cid, port uint32) (*Listener, error) {
	fd, err := socket()
	if err != nil {
		return nil, err
	}
	sa := sockaddrVM{Family: afVsock, CID: cid, Port: port}
	if err := sockcall(syscall.SYS_BIND, fd, &sa); err != nil {
		syscall.Close(fd)
		return nil, os.NewSyscallError("bind", err)
	}
	if err := syscall.Listen(fd, 128); err != nil {
		syscall.Close(fd)
		return nil, os.NewSyscallError("listen", err)
	}
	addr, err := getname(syscall.SYS_GETSOCKNAME, fd)
	if err != nil {
		syscall.Close(fd)
		return nil, err
	}
	return &Listener{f: os.NewFile(uintptr(fd), addr.String()), addr: addr}, nil
}

// Accept waits for and returns the next connection. After Close it returns
// net.ErrClosed.
func (l *Listener) Accept() (net.Conn, error) {
	c, err := l.accept()
	if err != nil {
		if l.closed.Load() {
			err = net.ErrClosed
		}
		return nil, err // avoid returning a typed nil inside net.Conn
	}
	return c, nil
}

func (l *Listener) accept() (*Conn, error) {
	rc, err := l.f.SyscallConn()
	if err != nil {
		return nil, err
	}
	var nfd int
	var opErr error
	err = rc.Read(func(fd uintptr) bool {
		var sa sockaddrVM
		sl := uint32(unsafe.Sizeof(sa))
		r, _, e := syscall.Syscall6(syscall.SYS_ACCEPT4, fd, uintptr(unsafe.Pointer(&sa)), uintptr(unsafe.Pointer(&sl)),
			syscall.SOCK_NONBLOCK|syscall.SOCK_CLOEXEC, 0, 0)
		// The kernel gives up its wait, also on a non-blocking socket, when a
		// signal is pending, and Go's scheduler sends itself signals.
		for e == syscall.EINTR {
			r, _, e = syscall.Syscall6(syscall.SYS_ACCEPT4, fd, uintptr(unsafe.Pointer(&sa)), uintptr(unsafe.Pointer(&sl)),
				syscall.SOCK_NONBLOCK|syscall.SOCK_CLOEXEC, 0, 0)
		}
		if e == syscall.EAGAIN {
			return false
		}
		if e != 0 {
			opErr = os.NewSyscallError("accept4", e)
		} else {
			nfd = int(r)
		}
		return true
	})
	if err != nil {
		return nil, err
	}
	if opErr != nil {
		return nil, opErr
	}
	return newConn(nfd)
}

// Close stops the listener.
func (l *Listener) Close() error {
	l.closed.Store(true)
	return l.f.Close()
}

// Addr returns the bound address.
func (l *Listener) Addr() net.Addr { return l.addr }

// Dial connects to (cid, port), giving up after timeout (0 means no limit).
func Dial(cid, port uint32, timeout time.Duration) (*Conn, error) {
	fd, err := socket()
	if err != nil {
		return nil, err
	}
	sa := sockaddrVM{Family: afVsock, CID: cid, Port: port}
	err = sockcall(syscall.SYS_CONNECT, fd, &sa)
	if err != nil && err != syscall.EINPROGRESS {
		syscall.Close(fd)
		return nil, os.NewSyscallError("connect", err)
	}
	f := os.NewFile(uintptr(fd), "vsock")
	if err == syscall.EINPROGRESS {
		if timeout > 0 {
			f.SetWriteDeadline(time.Now().Add(timeout))
		}
		rc, rerr := f.SyscallConn()
		if rerr != nil {
			f.Close()
			return nil, rerr
		}
		var soErr int
		// The poller runs this callback once immediately, before the socket
		// is writable. SO_ERROR is 0 both then and on success, so only
		// treat the connect as done when it reports an error or the peer
		// address is set; otherwise return false and wait for writability.
		werr := rc.Write(func(fd uintptr) bool {
			soErr, err = syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_ERROR)
			if err != nil || (soErr != 0 && soErr != int(syscall.EINPROGRESS) && soErr != int(syscall.EALREADY)) {
				return true
			}
			_, perr := getname(syscall.SYS_GETPEERNAME, int(fd))
			return perr == nil
		})
		if werr == nil && err == nil && soErr != 0 {
			werr = os.NewSyscallError("connect", syscall.Errno(soErr))
		}
		if werr == nil {
			werr = err
		}
		if werr != nil {
			f.Close()
			return nil, werr
		}
		f.SetWriteDeadline(time.Time{})
	}
	c, err := wrap(f)
	if err != nil {
		f.Close()
		return nil, err
	}
	return c, nil
}

// Conn is a vsock stream connection.
type Conn struct {
	*os.File
	local, remote Addr
}

func newConn(fd int) (*Conn, error) {
	f := os.NewFile(uintptr(fd), "vsock")
	c, err := wrap(f)
	if err != nil {
		f.Close()
		return nil, err
	}
	return c, nil
}

func wrap(f *os.File) (*Conn, error) {
	c := &Conn{File: f}
	rc, err := f.SyscallConn()
	if err != nil {
		return nil, err
	}
	var lerr, rerr error
	if err := rc.Control(func(fd uintptr) {
		c.local, lerr = getname(syscall.SYS_GETSOCKNAME, int(fd))
		c.remote, rerr = getname(syscall.SYS_GETPEERNAME, int(fd))
	}); err != nil {
		return nil, err
	}
	if lerr != nil {
		return nil, lerr
	}
	return c, rerr
}

func (c *Conn) LocalAddr() net.Addr  { return c.local }
func (c *Conn) RemoteAddr() net.Addr { return c.remote }

// PeerCID is the CID of the other end, as assigned by the hypervisor.
func (c *Conn) PeerCID() uint32 { return c.remote.CID }

// CloseWrite shuts down the sending side, so the peer sees EOF.
func (c *Conn) CloseWrite() error {
	rc, err := c.File.SyscallConn()
	if err != nil {
		return err
	}
	var serr error
	if err := rc.Control(func(fd uintptr) { serr = syscall.Shutdown(int(fd), syscall.SHUT_WR) }); err != nil {
		return err
	}
	return serr
}
