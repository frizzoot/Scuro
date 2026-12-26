package cli

import (
	"bytes"
	"io"
)

// -json for the commands that change a VM's state (stop, pause, resume,
// rm). start, restart, create, clone and rename write their own. The
// command runs as usual with its text held back; on success one object is
// printed: "schema_version", "action" and "name". A failure prints the usual
// text on standard error and exits non-zero, with nothing on standard output.

type cmdFunc func(args []string, stdout, stderr io.Writer) int

// lifecycleJSON adds -json to lifecycle commands that start nothing. nameOf
// says which VM the arguments name. restart writes its own JSON, from the
// start reply.
func lifecycleJSON(action string, nameOf func(args []string) (name, other string), run cmdFunc) cmdFunc {
	return func(args []string, stdout, stderr io.Writer) int {
		rest, asJSON := jsonFlag(args)
		if !asJSON {
			return run(args, stdout, stderr)
		}
		var text bytes.Buffer
		if rc := run(rest, &text, stderr); rc != 0 {
			return rc
		}
		name, _ := nameOf(rest)
		return writeJSONObject(stdout, stderr, map[string]any{"action": action, "name": name})
	}
}

// lastArg is the last argument: the VM name for stop, start, pause, resume,
// restart and rm.
func lastArg(args []string) (string, string) {
	if len(args) == 0 {
		return "", ""
	}
	return args[len(args)-1], ""
}
