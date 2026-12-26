package cli

import (
	"fmt"
	"strings"

	"scuro/internal/app"
	"scuro/internal/daemon"
	"scuro/internal/helperipc"
	"scuro/internal/term"
)

// Activity indicators for the command line. While a command waits (for the
// daemon, for a large file to be read), one line on the terminal shows a
// turning mark, what is happening and, after a few seconds, for how long:
//
//	/ Stopping web  12s
//
// A task made of known steps adds a bar and the step count:
//
//	/ [██░░] 2/4  Signing gpu-base
//
// The line is drawn on stderr and only when stderr is a terminal. It is erased
// before anything else is printed, so the output of a command is the same with
// and without it; pipes, logs and scripts never see it. SCURO_NO_PROGRESS=1
// (or TERM=dumb) turns it off.

// uiStep starts an activity line for step i of n.
func uiStep(i, n int, format string, a ...any) *app.BusyLine {
	return app.UIBusy("%s", stepText(i, n, fmt.Sprintf(format, term.SafeArgs(a)...)))
}

// stepText is the label of step i of n: a bar, the count, then what the step does.
func stepText(i, n int, label string) string {
	return fmt.Sprintf("%s %d/%d  %s", stepBar(i, n), i, n, label)
}

// stepBar draws step i of n as a bar: finished steps and the current one are
// filled. Up to 10 steps get a cell each; more share 10 cells.
func stepBar(i, n int) string {
	n = max(n, 1)
	i = max(0, min(i, n))
	cells := min(n, 10)
	fill := (i*cells + n - 1) / n
	return "[" + strings.Repeat("█", fill) + strings.Repeat("░", cells-fill) + "]"
}

// daemonStep is daemonCall for request i of n of one command: with more than
// one, the activity line shows the steps.
func daemonStep(i, n int, req helperipc.Request) (*helperipc.Response, error) {
	if n < 2 {
		return app.DaemonCall(req)
	}
	b := uiStep(i, n, "%s", app.OpBusy(req))
	defer b.Stop()
	return daemon.Call(app.DaemonSocket, req)
}
