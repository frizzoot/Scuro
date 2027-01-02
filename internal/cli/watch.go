package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"

	"scuro/internal/app"
	"scuro/internal/daemon"
	"scuro/internal/helperipc"
	"scuro/internal/term"
)

// watchSilence is how long watch waits for a record. Tests make it shorter.
var watchSilence = daemon.WatchSilence

// watchCmd prints the status of a running VM for another program, one JSON
// object in each line, until this boot of the VM ends.
func watchCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("watch", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = flagUsage(fs, stderr)
	instance := fs.String("instance", "", "watch only the VM instance with this ID")
	asJSON := fs.Bool("json", false, "write one JSON object in each line (required)")
	stdinCancel := fs.Bool("stdin-cancel", false, "end when standard input closes")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 1 || !*asJSON || flagGiven(fs, "instance") && !validInstance(*instance) {
		fs.Usage()
		return 2
	}
	name := vmName(fs.Arg(0))
	w, err := daemon.OpenWatch(app.DaemonSocket, name, *instance, watchSilence)
	if err != nil {
		watchRefused(err, name, *instance, stderr)
		return 1
	}
	defer w.Close()
	ctx, cancel := context.WithCancel(context.Background())
	if *stdinCancel {
		ctx, cancel = untilStdinCloses(ctx)
	}
	defer cancel()
	defer context.AfterFunc(ctx, func() { w.Close() })()
	enc := json.NewEncoder(stdout)
	for {
		rec, err := w.Next()
		if ctx.Err() != nil {
			return 130
		}
		if err != nil {
			why := "The connection to the Scuro service was lost"
			if daemon.WatchTimedOut(err) {
				why = "The Scuro service does not answer any more"
			}
			term.UIErr(stderr, fmt.Sprintf("%s. %s may still be running", why, name))
			return 1
		}
		if err := enc.Encode(struct {
			Schema int `json:"schema_version"`
			helperipc.WatchRecord
		}{listSchemaVersion, rec}); err != nil {
			return 1 // the reader is gone
		}
		if rec.Record == helperipc.WatchEnded {
			return 0
		}
	}
}

// watchRefused says why there is no status stream.
func watchRefused(err error, name, instance string, stderr io.Writer) {
	req := helperipc.Request{Op: helperipc.OpWatch, Name: name, ExpectedInstance: instance}
	var no *daemon.WatchRefusedError
	switch {
	case !errors.As(err, &no):
		app.DaemonUnreachable(stderr, err)
	case helperipc.IsOldDaemon(req.Op, no.Msg):
		term.UIErr(stderr, "The running Scuro service is older than this command and has no status stream",
			"Stop the VMs, then restart the services: "+restartServices)
	default:
		msg := helperipc.PlainError(no.Msg)
		term.UIErr(stderr, msg, opHint(req, msg))
	}
}
