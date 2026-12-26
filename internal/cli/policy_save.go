package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"scuro/internal/app"
	"scuro/internal/term"
)

// policySaveCmd writes the policy in force for a VM to a new file: the policy
// a backup does not hold, for a start on a replacement host. image.name in
// the file names the VM's image.
func policySaveCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("policy save", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = flagUsage(fs, stderr)
	asJSON := fs.Bool("json", false, "write the result as JSON")
	operands, err := parseAnywhere(fs, args)
	if errors.Is(err, flag.ErrHelp) {
		return 0
	}
	if err != nil || len(operands) != 2 {
		fmt.Fprint(stderr, SynopsisOf("policy save"))
		return 2
	}
	m, ok := vmArg(operands[0], stderr)
	if !ok {
		return 1
	}
	name, file := m.Name, operands[1]
	text, image, running, err := app.VMPolicyFile(app.DaemonCall, name)
	if err != nil {
		msg, hint := errHint(err)
		term.UIErr(stderr, msg, hint)
		return 1
	}
	f, err := os.OpenFile(file, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if errors.Is(err, os.ErrExist) {
		term.UIErr(stderr, file+" already exists", "Choose a file name that does not exist yet")
		return 1
	}
	if err != nil {
		term.UIErr(stderr, "Cannot write "+file+": "+term.ErrText(err))
		return 1
	}
	_, werr := f.Write(text)
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		os.Remove(file)
		term.UIErr(stderr, "Cannot write "+file+": "+term.ErrText(werr))
		return 1
	}
	if *asJSON {
		return writeJSONObject(stdout, stderr, map[string]any{"action": "policy save", "name": name, "file": file, "image": image, "running": running})
	}
	term.UIOK(stdout, "Saved the policy of %s", name)
	rows := [][2]string{{"File", file}}
	if image != "" {
		rows = append(rows, [2]string{"Image", term.Clean(image)})
	}
	term.UIRows(stdout, rows...)
	return 0
}
