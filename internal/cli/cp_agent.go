package cli

import (
	"context"
	"errors"
	"io"
	"os"
	"path"
	"strings"
	"sync/atomic"
	"time"

	"scuro/internal/app"
	"scuro/internal/filecopy"
	"scuro/internal/proto"
	"scuro/internal/term"
)

// errCopyCancelled ends a copy that the user or the calling program stopped.
var errCopyCancelled = errors.New("the copy was cancelled")

// copyCancelLimit is how long a cancelled copy waits for the VM to remove the
// file it was writing.
var copyCancelLimit = 5 * time.Second

// maxCopyNote is how much of a VM's own error text a copy keeps.
const maxCopyNote = 4 << 10

// agentCopy copies through the VM's guest agent: a tar stream over the same
// session as `scuro exec`, so the VM needs no sshd and no listen rule. It
// returns handled=false, with nothing moved, when the VM's policy has no
// host_exec or the agent cannot run commands, and `scuro cp` then uses ssh as
// before. Whatever comes out of a VM is unpacked only as plain files and
// directories under the destination, and only under the name that was requested
// (see package filecopy).
func agentCopy(ctx context.Context, a cpArgs, vm string, stderr io.Writer) (handled bool, rc int) {
	last := a.paths[len(a.paths)-1]
	sources := a.paths[:len(a.paths)-1]
	if _, upload := vmPath(last); upload {
		handled, err := agentPut(ctx, a, vm, sources, remotePart(last))
		if !handled {
			return false, 0
		}
		return true, reportCopy(stderr, vm, err)
	}
	if len(sources) > 1 {
		if fi, err := os.Stat(last); (err != nil || !fi.IsDir()) && !strings.HasSuffix(last, "/") {
			term.UIErr(stderr, "With more than one source, the destination must be a directory")
			return true, 2
		}
	}
	var room *int64 // for all sources together
	if a.maxMiB != 0 {
		n := int64(a.maxMiB) << 20
		room = &n
	}
	for i, src := range sources {
		handled, err := agentGet(ctx, a, vm, remotePart(src), last, room)
		if !handled && i == 0 {
			return false, 0
		}
		if err != nil {
			return true, reportCopy(stderr, vm, err)
		}
	}
	return true, 0
}

// reportCopy prints why a copy failed and returns the exit status.
func reportCopy(stderr io.Writer, vm string, err error) int {
	switch {
	case err == nil:
		return 0
	case reportDaemonDial(stderr, err):
	case errors.Is(err, errCopyCancelled):
		term.UIErr(stderr, "The copy was cancelled. Files that were already copied stay")
	case instanceChanged(err):
		term.UIErr(stderr, replacedText(vm), "Select the VM again")
	default:
		term.UIErr(stderr, term.ErrText(err))
	}
	return 1
}

// noAgentCopy reports whether err means that this VM takes no copies through
// its agent.
func noAgentCopy(err error) bool {
	m := err.Error()
	return strings.Contains(m, proto.MsgHostExecOff) || strings.Contains(m, "cannot run commands") ||
		strings.Contains(m, "no workload")
}

// agentPut copies the local sources to remote in the VM.
func agentPut(ctx context.Context, a cpArgs, vm string, sources []string, remote string) (handled bool, err error) {
	if remote == "" {
		remote = "./"
	}
	conn, err := dialExecInstance(app.DaemonSocket, vm, &proto.ExecRequest{Kind: proto.ExecPut, Path: remote}, a.instance)
	if err != nil {
		return !noAgentCopy(err), err
	}
	defer conn.Close()
	pr, pw := io.Pipe()
	packed := make(chan error, 1)
	go func() {
		err := filecopy.Pack(pw, sources, a.recursive)
		pw.CloseWithError(err)
		packed <- err
	}()
	// The end of the stream lets the VM remove the file it was writing. A VM
	// that does not answer then loses the connection.
	defer context.AfterFunc(ctx, func() {
		pw.CloseWithError(errCopyCancelled)
		time.AfterFunc(copyCancelLimit, func() { conn.Close() })
	})()
	note := &capped{max: maxCopyNote}
	code, _, err := runExecSession(conn, pr, io.Discard, note, 0)
	pr.Close()
	perr := <-packed
	switch {
	case code == 0 && err == nil && perr == nil:
		return true, nil
	case ctx.Err() != nil:
		return true, errCopyCancelled
	case perr != nil && !errors.Is(perr, io.ErrClosedPipe): // not only because the VM stopped reading
		return true, perr
	case err != nil:
		return true, err
	}
	return true, copyFailed("to", vm, note.String())
}

// agentGet copies one file or folder of the VM to dest on this machine.
func agentGet(ctx context.Context, a cpArgs, vm, remote, dest string, room *int64) (handled bool, err error) {
	conn, err := dialExecInstance(app.DaemonSocket, vm, &proto.ExecRequest{Kind: proto.ExecGet, Path: remote, Recursive: a.recursive}, a.instance)
	if err != nil {
		return !noAgentCopy(err), err
	}
	defer conn.Close()
	defer context.AfterFunc(ctx, func() { conn.Close() })()
	pr, pw := io.Pipe()
	var ended, refused atomic.Bool
	unpacked := make(chan error, 1)
	go func() {
		want := &filecopy.Want{Name: path.Base(path.Clean(remote)), Recursive: a.recursive, Room: room}
		if room != nil {
			want.MaxBytes = filecopy.StreamLimit(*room, a.recursive)
		}
		err := filecopy.Unpack(pr, dest, want)
		if err != nil && !ended.Load() {
			refused.Store(true) // this side stops the copy, so the rest need not arrive
			conn.Close()
		}
		pr.CloseWithError(err)
		unpacked <- err
	}()
	note := &capped{max: maxCopyNote}
	code, _, err := runExecSession(conn, nil, pw, note, 0)
	ended.Store(true)
	pw.Close()
	uerr := <-unpacked
	switch {
	case code == 0 && err == nil && uerr == nil:
		return true, nil
	case refused.Load():
		return true, uerr
	case ctx.Err() != nil:
		return true, errCopyCancelled
	case err != nil:
		return true, err
	case code != 0:
		return true, copyFailed("from", vm, note.String())
	}
	return true, uerr
}

// copyFailed is a copy that the other side ended, with the reason it gave.
func copyFailed(way, vm, why string) error {
	msg := "the copy " + way + " " + vm + " failed"
	if why, _, _ = strings.Cut(strings.TrimSpace(why), "\n"); why != "" {
		msg += ": " + why
	}
	return errors.New(msg)
}

// remotePart returns the path of a VM argument. Agent copies run as the
// workload's user. Only SSH copies can select an account.
func remotePart(s string) string {
	_, p, _ := strings.Cut(s, ":")
	return p
}
