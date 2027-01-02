package cli

import (
	"context"
	"errors"
	"flag"
	"io"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"syscall"

	"scuro/internal/fit"
	"scuro/internal/session"
	"scuro/internal/term"
)

// sessionProgram is what a session runs: this program, by its path. After an
// update of Scuro, the next command of an open session is the new version.
var sessionProgram = os.Executable

// sessionCmd runs commands of Scuro for a program at the other end of stdin and
// stdout. Its request names each command, so no shell reads an argument.
func sessionCmd(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("session", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = flagUsage(fs, stderr)
	asJSON := fs.Bool("json", false, "read requests and write records, one JSON object in each line")
	pack := fs.String("pack", "", "write the files in this `directory` to standard output, as a tar archive")
	unpack := fs.String("unpack", "", "make the files of a tar archive from standard input in this `directory`")
	size := fs.Int64("bytes", 0, "with -unpack, the size of all files. Fail when the disk has no space for `N` bytes, or when the files are larger")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	sized := flagGiven(fs, "bytes")
	if fs.NArg() != 0 || fs.NFlag() == 0 || *asJSON && fs.NFlag() != 1 || *pack != "" && fs.NFlag() != 1 || sized && (*unpack == "" || *size < 0) {
		fs.Usage()
		return 2
	}
	if !sized {
		*size = anySize
	}
	if !*asJSON {
		return sessionTree(*pack, *unpack, *size, stdin, stdout, stderr)
	}
	program, err := sessionProgram()
	if err != nil {
		term.UIErr(stderr, "cannot find the program of Scuro: "+err.Error())
		return 1
	}
	// Without a handler, a write to a connection that is gone ends this program,
	// and the commands that have to finish with it. The handler does not reach the
	// commands, which a signal that is ignored would.
	gone := make(chan os.Signal, 1)
	signal.Notify(gone, syscall.SIGPIPE)
	defer signal.Stop(gone)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGHUP, syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	name := ""
	if u, err := user.Current(); err == nil {
		name = u.Username
	}
	// The files stay in memory if the account has a directory for that. A copy is too
	// large for that, and /tmp is often in memory too.
	places := session.Places{Files: os.Getenv("XDG_RUNTIME_DIR"), Folders: "/var/tmp", Kept: keptFiles()}
	for _, at := range []*string{&places.Files, &places.Folders} {
		if info, err := os.Stat(*at); err != nil || !info.IsDir() {
			*at = ""
		}
	}
	if err := session.Serve(ctx, program, name, os.Getuid(), places, stdin, stdout); errors.Is(err, session.ErrProtocol) {
		term.UIErr(stderr, err.Error())
		return 2
	}
	return 0
}

// keptFiles is where a session leaves a file for a command in a terminal.
func keptFiles() string {
	dir, err := userStateDir()
	if err != nil {
		return ""
	}
	return filepath.Join(dir, "session")
}

// spareDisk is what stays free on the disk of a directory that a copy fills.
const spareDisk = 1 << 30

// anySize is a copy that nobody announced a total for.
const anySize = -1

// diskRoom refuses size more bytes in directory when they would fill the disk.
func diskRoom(folder string, size int64) error {
	var disk syscall.Statfs_t
	if syscall.Statfs(folder, &disk) == nil && disk.Bavail*fit.BlockSize(&disk) < uint64(size)+spareDisk {
		return errors.New("the disk of this host has no space for a copy of " + fit.Bytes(uint64(size)))
	}
	return nil
}

// copyLimit holds a copy to the total that it was announced with, if there is one,
// and to the space on the disk, which other programs use at the same time.
func copyLimit(folder string, total int64) func(size int64) error {
	left := total
	return func(size int64) error {
		if total != anySize {
			if size > left {
				return errors.New("the files are larger than the " + fit.Bytes(uint64(total)) + " of this copy. Start the copy again")
			}
			left -= size
		}
		return diskRoom(folder, size)
	}
}

// sessionTree sends the files of a copy, or receives them. The archive has a
// connection of its own, so a large copy does not delay the session.
func sessionTree(pack, unpack string, size int64, stdin io.Reader, stdout, stderr io.Writer) int {
	var err error
	if pack != "" {
		err = session.Pack(pack, stdout)
	} else {
		if err = diskRoom(unpack, max(size, 0)); err == nil {
			err = session.Unpack(unpack, stdin, copyLimit(unpack, size))
		}
	}
	if err != nil {
		term.UIErr(stderr, term.ErrText(err))
		return 1
	}
	return 0
}
