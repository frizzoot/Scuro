package cli

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"time"

	"scuro/internal/app"
	"scuro/internal/daemon"
	"scuro/internal/helperipc"
	"scuro/internal/proto"
	"scuro/internal/term"
)

// watchSilence is how long watch waits for a record. The service sends one at
// least every helperipc.WatchHeartbeatEvery.
var watchSilence = 4 * helperipc.WatchHeartbeatEvery

// watchCmd prints the status of a running VM for another program, one JSON
// object in each line, until this boot of the VM ends.
func watchCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("watch", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = flagUsage(fs, stderr)
	instance := fs.String("instance", "", "watch only the VM instance with this ID")
	asJSON := fs.Bool("json", false, "write one JSON object in each line (required)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 1 || !*asJSON || flagGiven(fs, "instance") && !validInstance(*instance) {
		fs.Usage()
		return 2
	}
	name := vmName(fs.Arg(0))
	c, err := openWatch(helperipc.Request{Op: helperipc.OpWatch, Name: name, ExpectedInstance: *instance}, stderr)
	if err != nil {
		return 1
	}
	defer c.Close()
	enc := json.NewEncoder(stdout)
	for {
		c.SetReadDeadline(time.Now().Add(watchSilence))
		var rec helperipc.WatchRecord
		if err := proto.ReadMax(c, daemon.TypeWatch, &rec, helperipc.MaxFrame); err != nil {
			why := "The connection to the Scuro service was lost"
			if ne := net.Error(nil); errors.As(err, &ne) && ne.Timeout() {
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

// openWatch asks the service for a status stream. It says why there is none.
func openWatch(req helperipc.Request, stderr io.Writer) (net.Conn, error) {
	c, err := net.DialTimeout("unix", app.DaemonSocket, 5*time.Second)
	if err != nil {
		app.DaemonUnreachable(stderr, err)
		return nil, err
	}
	var resp helperipc.Response
	c.SetDeadline(time.Now().Add(time.Minute)) // a start of another VM can hold up the answer
	if err = proto.WriteMax(c, daemon.TypeRequest, req, helperipc.MaxFrame); err == nil {
		err = daemon.ReadCLIResponse(c, &resp)
	}
	switch {
	case err != nil:
		app.DaemonUnreachable(stderr, err)
	case helperipc.IsOldDaemon(req.Op, resp.Error):
		err = errors.New(resp.Error)
		term.UIErr(stderr, "The running Scuro service is older than this command and has no status stream",
			"Stop the VMs, then restart the services: "+restartServices)
	case resp.Error != "":
		err = errors.New(resp.Error)
		msg := helperipc.PlainError(resp.Error)
		term.UIErr(stderr, msg, opHint(req, msg))
	default:
		c.SetDeadline(time.Time{})
		return c, nil
	}
	c.Close()
	return nil, err
}
