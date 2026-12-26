package cli

import (
	"flag"
	"fmt"
	"io"
	"os/user"
	"strconv"

	"scuro/internal/app"
	"scuro/internal/helperipc"
	"scuro/internal/term"
)

var diskUsage = usageOf("disk")

func diskCmd(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	asJSON := false
	if len(args) > 0 && args[0] == "ls" {
		args, asJSON = jsonFlag(args)
	}
	switch {
	case len(args) == 1 && args[0] == "ls":
		resp, err := app.DaemonCall(helperipc.Request{Op: helperipc.OpDisks})
		if err != nil {
			app.DaemonUnreachable(stderr, err)
			return 1
		}
		if resp.Error != "" {
			term.UIErr(stderr, resp.Error)
			return 1
		}
		if asJSON {
			return writeJSON(stdout, stderr, "disks", resp.Disks)
		}
		writeDisks(stdout, resp.Disks)
		if len(resp.Disks) == 0 {
			term.UINote(stderr, "No VM disks")
		}
		return 0
	case len(args) > 0 && args[0] == "rm":
		fs := flag.NewFlagSet("disk rm", flag.ContinueOnError)
		fs.SetOutput(stderr)
		fs.Usage = func() { fmt.Fprint(stderr, diskUsage) }
		var yes bool
		fs.BoolVar(&yes, "y", false, "skip confirmation")
		fs.BoolVar(&yes, "yes", false, "skip confirmation")
		id := fs.String("id", "", "remove only this disk ID")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		if fs.NArg() != 1 || !helperipc.ValidImageName(fs.Arg(0)) || (flagGiven(fs, "id") && !validInstance(*id)) {
			fs.Usage()
			return 2
		}
		name := fs.Arg(0)
		if !yes && !canPrompt(stdout) {
			term.UIErr(stderr, "Run in a terminal to confirm disk removal, or pass -y for unattended removal")
			return 2
		}
		if *id != "" && !diskHasID(name, *id, stderr) {
			return 1
		}
		if !yes && !confirmYes(stdin, stdout, app.ChangeRemoveDisk(name).Question) {
			term.UINote(stderr, "Cancelled. The VM disk was kept")
			return 1
		}
		req := app.ChangeRemoveDisk(name).Req
		req.ExpectedDiskID = *id
		resp, err := app.DaemonCall(req)
		if err != nil {
			app.DaemonUnreachable(stderr, err)
			return 1
		}
		if resp.Error != "" {
			term.UIErr(stderr, resp.Error, "List disks: scuro disk ls")
			return 1
		}
		term.UIOK(stdout, "Removed the disk of %s. Its next start copies the image again", name)
		return 0
	}
	fmt.Fprint(stderr, diskUsage)
	return 2
}

// diskHasID checks, before a removal bound to an ID, that the disk of name
// has it, and reports why not. The helper checks the ID again as it deletes.
// This look first is for a daemon or helper from before disks had an ID,
// still running during an upgrade: it would ignore the ID and delete, but it
// also lists no ID, so nothing is sent to it.
func diskHasID(name, id string, stderr io.Writer) bool {
	resp, err := app.DaemonCall(helperipc.Request{Op: helperipc.OpDisks, Name: name})
	if err != nil {
		app.DaemonUnreachable(stderr, err)
		return false
	}
	if resp.Error != "" {
		term.UIErr(stderr, resp.Error)
		return false
	}
	const list = "List disks: scuro disk ls"
	for _, d := range resp.Disks {
		switch {
		case d.Name != name:
			continue
		case d.Unreadable:
			term.UIErr(stderr, "The disk record of "+name+" cannot be read. Nothing was removed", list)
		case d.ID == "":
			term.UIErr(stderr, "The disk of "+name+" has no ID to check. Nothing was removed", "To remove it by name, run scuro disk rm "+name)
		case d.ID != id:
			term.UIErr(stderr, "The disk of "+name+" is not the disk with this ID. Nothing was removed", list)
		default:
			return true
		}
		return false
	}
	term.UIErr(stderr, "No disk is available to remove for this account", list)
	return false
}

func writeDisks(w io.Writer, ds []helperipc.DiskInfo) {
	t := term.NewTable("NAME", "SIZE", "IMAGE", "KEPT", "OWNER", "IN USE")
	for _, d := range ds {
		if d.Unreadable {
			t.Add(term.Clean(d.Name), "-", "Record unreadable", "Unknown", "Unknown", "Unknown")
			continue
		}
		owner := "root"
		if d.OwnerUID != 0 {
			owner = "uid " + strconv.Itoa(d.OwnerUID)
			if u, err := user.LookupId(strconv.Itoa(d.OwnerUID)); err == nil {
				owner = u.Username
			}
		}
		kept, use := "Yes", "No"
		if d.Ephemeral {
			kept = "Until stop"
		}
		if d.InUse {
			use = "Yes"
		}
		t.Add(term.Clean(d.Name), term.HumanBytes(d.Bytes), term.Clean(d.Image), kept, term.Clean(owner), use)
	}
	t.Print(w)
}
