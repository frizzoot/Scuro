package agent

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"syscall"
	"unsafe"

	"scuro/internal/proto"
)

// ttyGroup is the group of terminals, as in the options of the devpts mount.
const ttyGroup = 5

// openTerminal makes a terminal of the given size for uid. The agent reads and
// writes master, and a command gets slave as its input and output.
func openTerminal(size proto.ExecSize, uid int) (master, slave *os.File, err error) {
	master, err = os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		return nil, nil, fmt.Errorf("open a terminal: %w", err)
	}
	defer func() {
		if err != nil {
			master.Close()
			if slave != nil {
				slave.Close()
			}
			err = fmt.Errorf("open a terminal: %w", err)
		}
	}()
	var number, locked int32
	if err = ioctl(master, syscall.TIOCGPTN, unsafe.Pointer(&number)); err != nil {
		return nil, nil, err
	}
	if err = ioctl(master, syscall.TIOCSPTLCK, unsafe.Pointer(&locked)); err != nil {
		return nil, nil, err
	}
	if err = resizeTerminal(master, size); err != nil {
		return nil, nil, err
	}
	slave, err = os.OpenFile("/dev/pts/"+strconv.Itoa(int(number)), os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		return nil, nil, err
	}
	// Programs such as tmux open their terminal again by its name.
	if os.Geteuid() == 0 {
		if err = slave.Chown(uid, ttyGroup); err != nil {
			return nil, slave, err
		}
	}
	return master, slave, nil
}

// resizeTerminal sets the size of a terminal. The kernel then sends SIGWINCH to
// the program in its foreground.
func resizeTerminal(master *os.File, size proto.ExecSize) error {
	ws := struct{ row, col, x, y uint16 }{row: size.Rows, col: size.Cols}
	return ioctl(master, syscall.TIOCSWINSZ, unsafe.Pointer(&ws))
}

// ioctl does not use f.Fd, which would make a read of f block the close of f.
func ioctl(f *os.File, req uintptr, arg unsafe.Pointer) error {
	c, err := f.SyscallConn()
	if err != nil {
		return err
	}
	var errno syscall.Errno
	if err := c.Control(func(fd uintptr) { _, _, errno = syscall.Syscall(syscall.SYS_IOCTL, fd, req, uintptr(arg)) }); err != nil {
		return err
	}
	if errno != 0 {
		return errno
	}
	return nil
}

// terminalInput is the input side of a terminal. Closing it does nothing,
// because the same file carries the output.
type terminalInput struct{ *os.File }

func (terminalInput) Close() error { return nil }

// killSession kills every process of a session. A shell with a terminal gives
// each of its jobs a process group, so one signal to a group is not enough.
func killSession(sid int) {
	syscall.Kill(-sid, syscall.SIGKILL)
	// A process can start another one while this reads the list.
	for range 10 {
		found := false
		entries, _ := os.ReadDir("/proc")
		for _, e := range entries {
			pid, err := strconv.Atoi(e.Name())
			if err != nil {
				continue
			}
			if state, session := processSession(pid); session == sid && state != "Z" {
				found = true
				syscall.Kill(pid, syscall.SIGKILL)
			}
		}
		if !found {
			return
		}
	}
}

// processSession is the state and the session of a process, or 0 if it is gone.
func processSession(pid int) (state string, session int) {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return "", 0
	}
	// The name of the program is in parentheses and can have spaces and ")".
	s := string(b)
	f := strings.Fields(s[strings.LastIndexByte(s, ')')+1:])
	if len(f) < 4 { // state, parent, group, session
		return "", 0
	}
	session, _ = strconv.Atoi(f[3])
	return f[0], session
}
