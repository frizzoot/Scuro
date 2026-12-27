package app

import (
	"errors"
	"fmt"
	"io"
	iofs "io/fs"
	"os"
	"syscall"

	"scuro/internal/daemon"
	"scuro/internal/doctor"
	"scuro/internal/helperipc"
	"scuro/internal/term"
)

var DaemonSocket = daemon.DefaultSocket

// DaemonDialError is a failed connection to the daemon socket, so commands
// that open a stream explain it the same way as every other command.
type DaemonDialError struct {
	socket string
	Err    error
}

func (e *DaemonDialError) Error() string {
	return fmt.Sprintf("cannot reach the daemon at %s: %v", e.socket, e.Err)
}

func (e *DaemonDialError) Unwrap() error { return e.Err }

// DaemonUnreachable explains a failed connection to the daemon socket.
func DaemonUnreachable(stderr io.Writer, err error) {
	switch {
	case errors.Is(err, iofs.ErrNotExist):
		term.UIErr(stderr, fmt.Sprintf("The daemon is not running (no socket at %s)", DaemonSocket),
			serviceHints(kernelRelease())...)
	case errors.Is(err, syscall.ECONNREFUSED):
		term.UIErr(stderr, fmt.Sprintf("The daemon is not accepting connections at %s", DaemonSocket),
			serviceHints(kernelRelease())...)
	case errors.Is(err, daemon.ErrCLIUserDenied), errors.Is(err, iofs.ErrPermission):
		term.UIErr(stderr, "This user may not use Scuro",
			"An administrator can allow it: sudo scuro user add "+term.CurrentUserName())
	default:
		term.UIErr(stderr, fmt.Sprintf("Cannot reach the daemon at %s: %v", DaemonSocket, err),
			"Check the service: systemctl status scuro")
	}
}

func kernelRelease() string {
	release, _ := os.ReadFile("/proc/sys/kernel/osrelease")
	return string(release)
}

// serviceHints name the next steps when the daemon does not run. Only one WSL2
// distribution can run it, because all of them share one kernel.
func serviceHints(kernel string) []string {
	hints := []string{"Check the service: systemctl status scuro"}
	if doctor.IsWSL(kernel) {
		hints = append(hints, "Only one WSL distribution can run Scuro at a time. If another one runs it, stop that one with wsl --terminate NAME, then run sudo systemctl restart scuro")
	}
	return hints
}

// Backend is what the dashboard needs from the daemon; tests replace it.
type Backend func(helperipc.Request) (*helperipc.Response, error)
