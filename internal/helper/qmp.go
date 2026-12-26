package helper

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"syscall"
	"time"
)

// qmpQuit asks QEMU to exit through its QMP socket.
func qmpQuit(socket string, uid int, timeout time.Duration) error {
	return qmpRun(socket, uid, "quit", timeout)
}

// qmpRun runs one argument-less QMP command (quit, stop, cont, system_powerdown) on
// the socket of the VM that runs as uid. Only these fixed command names are ever sent. Responses are read with a size cap;
// QEMU runs as an unprivileged user and its output is untrusted.
func qmpRun(socket string, uid int, command string, timeout time.Duration) error {
	switch command {
	case "quit", "stop", "cont", "system_powerdown", "query-status":
	default:
		return fmt.Errorf("qmp: command %q not allowed", command)
	}
	c, err := dialVM(socket, uid, timeout)
	if err != nil {
		return err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(timeout))
	r := bufio.NewReaderSize(c, 4096)
	// readLine reads up to the next reply, skipping asynchronous events
	// (STOP, RESUME...) that QEMU may send before it.
	readLine := func() error {
		for i := 0; i < 16; i++ {
			line, err := r.ReadSlice('\n')
			if err != nil {
				return fmt.Errorf("qmp: %w", err)
			}
			var v map[string]json.RawMessage
			if err := json.Unmarshal(line, &v); err != nil {
				return fmt.Errorf("qmp: %w", err)
			}
			if _, bad := v["error"]; bad {
				return fmt.Errorf("qmp: command failed")
			}
			if _, ev := v["event"]; !ev {
				return nil
			}
		}
		return fmt.Errorf("qmp: no reply")
	}
	if err := readLine(); err != nil { // greeting
		return err
	}
	for _, cmd := range []string{`{"execute":"qmp_capabilities"}`, `{"execute":"` + command + `"}`} {
		if _, err := c.Write([]byte(cmd + "\n")); err != nil {
			return err
		}
		if err := readLine(); err != nil {
			return err
		}
	}
	return nil
}

func waitForQMP(socket string, uid int, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		err := qmpRun(socket, uid, "query-status", time.Until(deadline))
		if err == nil || time.Now().After(deadline) ||
			(!errors.Is(err, os.ErrNotExist) && !errors.Is(err, syscall.ECONNREFUSED)) {
			return err
		}
		time.Sleep(25 * time.Millisecond)
	}
}
