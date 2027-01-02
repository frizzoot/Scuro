package agent

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"syscall"

	"scuro/internal/proto"
	"scuro/internal/pty"
)

// ttyGroup is the group of terminals, as in the options of the devpts mount.
const ttyGroup = 5

// openTerminal makes a terminal of the given size for uid. The agent reads and
// writes master, and a command gets slave as its input and output.
func openTerminal(size proto.ExecSize, uid int) (master, slave *os.File, err error) {
	master, slave, err = pty.Open(size.Cols, size.Rows)
	if err != nil {
		return nil, nil, err
	}
	// Programs such as tmux open their terminal again by its name.
	if os.Geteuid() == 0 {
		if err = slave.Chown(uid, ttyGroup); err != nil {
			master.Close()
			slave.Close()
			return nil, nil, fmt.Errorf("open a terminal: %w", err)
		}
	}
	return master, slave, nil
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
