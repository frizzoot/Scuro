package helper

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"scuro/internal/helperipc"
)

// oPath is O_PATH, which package syscall does not name.
const oPath = 0x200000

// dialVM connects to a unix socket that a VM's QEMU made in the VM's run
// directory. That directory belongs to the VM's own uid, so a QEMU that was
// broken into can put anything there, such as a link to a socket that trusts
// root. Only a real socket of that uid is accepted, and only when a process
// of that uid answers on it.
func dialVM(path string, uid int, timeout time.Duration) (*net.UnixConn, error) {
	const flags = oPath | syscall.O_NOFOLLOW | syscall.O_CLOEXEC
	dir, err := syscall.Open(filepath.Dir(path), flags|syscall.O_DIRECTORY, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: filepath.Dir(path), Err: err}
	}
	defer syscall.Close(dir)
	fd, err := syscall.Openat(dir, filepath.Base(path), flags, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	defer syscall.Close(fd)
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return nil, &os.PathError{Op: "stat", Path: path, Err: err}
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFSOCK || st.Uid != uint32(uid) {
		return nil, fmt.Errorf("%s is not a socket of the VM", path)
	}
	// The descriptor names the checked socket, whatever its path is by now.
	c, err := net.DialTimeout("unix", fmt.Sprintf("/proc/self/fd/%d", fd), timeout)
	if err != nil {
		return nil, err
	}
	conn := c.(*net.UnixConn)
	if peer, err := helperipc.PeerUID(conn); err != nil || peer != uid {
		conn.Close()
		return nil, fmt.Errorf("%s is not served by the VM", path)
	}
	return conn, nil
}
