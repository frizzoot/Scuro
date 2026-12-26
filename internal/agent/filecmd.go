package agent

import (
	"fmt"
	"io"

	"scuro/internal/filecopy"
)

// FileCommand is the agent's file helper, run as a child of the agent with the
// workload's identity and restrictions for `scuro cp`: `put DEST` unpacks a tar
// stream from stdin, `get PATH` and `get-r PATH` write one to stdout.
func FileCommand(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) != 2 {
		fmt.Fprintln(stderr, "usage: __file put DEST | get PATH | get-r PATH")
		return 2
	}
	var err error
	switch args[0] {
	case "put":
		err = filecopy.Unpack(stdin, args[1], nil)
	case "get":
		err = filecopy.Pack(stdout, []string{args[1]}, false)
	case "get-r":
		err = filecopy.Pack(stdout, []string{args[1]}, true)
	default:
		fmt.Fprintln(stderr, "unknown file command")
		return 2
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}
