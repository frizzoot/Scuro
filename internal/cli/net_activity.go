package cli

import (
	"flag"
	"fmt"
	"io"
	"net"
	"strconv"
	"time"

	"scuro/internal/app"
	"scuro/internal/helperipc"
	"scuro/internal/router"
	"scuro/internal/term"
)

const restartServices = "sudo systemctl restart scuro-helper.service scuro.service"

var netUsage = usageOf("net")

func netCmd(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] != "activity" {
		fmt.Fprint(stderr, netUsage)
		return 2
	}
	return netActivityCmd(args[1:], stdout, stderr)
}

// netActivityCmd shows what a running VM did with sites outside, from the
// memory of the router.
func netActivityCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("net activity", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprint(stderr, usageOf("net activity"))
		WriteFlags(stderr, fs)
	}
	instance := fs.String("instance", "", "read only the VM instance with this ID")
	asJSON := fs.Bool("json", false, "write the result as JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	// An empty ID would be a request without the check that was asked for.
	if fs.NArg() != 1 || (flagGiven(fs, "instance") && *instance == "") {
		fs.Usage()
		return 2
	}
	name := vmName(fs.Arg(0))
	req := helperipc.Request{Op: helperipc.OpNetActivity, Name: name, ExpectedInstance: *instance}
	resp, err := app.DaemonCall(req)
	switch {
	case err != nil:
		app.DaemonUnreachable(stderr, err)
		return 1
	case helperipc.IsOldDaemon(req.Op, resp.Error):
		term.UIErr(stderr, "The running Scuro service is older than this command and does not record network activity",
			"Stop the VMs, then restart the services: "+restartServices,
			"Recent refusals: scuro info "+name)
		if *asJSON {
			writeJSONObject(stdout, stderr, map[string]any{"name": name, "supported": false})
		}
		return 1
	case resp.Error != "":
		term.UIErr(stderr, resp.Error, opHint(req, resp.Error))
		return 1
	case resp.NetActivity == nil:
		term.UIErr(stderr, "The daemon sent no network activity for "+name)
		return 1
	}
	a := resp.NetActivity
	if *asJSON {
		return writeJSONObject(stdout, stderr, map[string]any{
			"name": name, "supported": true, "instance": a.Instance, "epoch": a.Epoch, "seq": a.Seq, "since": a.Since,
			"dropped": a.Dropped, "vm_events": a.Events, "entries": a.Entries,
		})
	}
	printNetActivity(stdout, a, time.Now())
	return 0
}

func printNetActivity(w io.Writer, a *helperipc.NetActivity, now time.Time) {
	since := clockOrDate(a.Since, now)
	var events [][2]string
	for _, e := range []struct {
		cause router.Cause
		count uint64
	}{
		{router.TooManyStreams, a.Events.TooManyStreams},
		{router.RateLimited, a.Events.RateLimited},
		{router.Malformed, a.Events.Malformed},
	} {
		if e.count > 0 {
			events = append(events, [2]string{e.cause.Text(), strconv.FormatUint(e.count, 10)})
		}
	}
	if len(a.Entries) == 0 {
		fmt.Fprintf(w, "No connection to a site observed since %s\n", since)
	} else {
		fmt.Fprintf(w, "Connections to sites since %s\n\n", since)
		t := term.NewTable("DESTINATION", "RESULT", "COUNT", "LAST SEEN")
		for _, e := range a.Entries {
			t.Add(activityDest(e), activityResult(e), strconv.FormatUint(e.Count, 10), clockOrDate(e.LastSeen, now))
		}
		t.Print(w)
	}
	if len(events) > 0 {
		fmt.Fprintln(w, "\nRefused before Scuro looked at the destination")
		term.UIRows(w, events...)
	}
	if a.Dropped > 0 {
		fmt.Fprintf(w, "\nThe list was full. Scuro removed %d older %s.\n", a.Dropped, term.Plural(int(min(a.Dropped, 2)), "row", "rows"))
	}
}

func activityDest(e helperipc.NetActivityRow) string {
	if e.Host == "" {
		return "Invalid name, port " + strconv.Itoa(e.Port)
	}
	return net.JoinHostPort(e.Host, strconv.Itoa(e.Port))
}

// activityResult says which kind of result it is, and which one exactly.
func activityResult(e helperipc.NetActivityRow) string {
	text := router.Cause(e.Code).Text()
	if text == "" {
		text = e.Code // from a newer service
	}
	switch router.CauseKind(e.Kind) {
	case router.KindOpened:
		return text
	case router.KindRefused:
		return "Refused: " + text
	case router.KindRequestRefused:
		return "Request refused: " + text
	}
	return "Failed: " + text
}

// clockOrDate is t in local time, with the date when it is not today.
func clockOrDate(t, now time.Time) string {
	t, now = t.Local(), now.Local()
	if t.YearDay() == now.YearDay() && t.Year() == now.Year() {
		return t.Format("15:04:05")
	}
	return t.Format("2006-01-02 15:04:05")
}
