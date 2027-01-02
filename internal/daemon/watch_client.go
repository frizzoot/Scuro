package daemon

import (
	"errors"
	"net"
	"time"

	"scuro/internal/helperipc"
	"scuro/internal/proto"
)

// WatchSilence is how long a reader of a status stream waits for a record. The
// daemon sends one at least every helperipc.WatchHeartbeatEvery.
const WatchSilence = 4 * helperipc.WatchHeartbeatEvery

// WatchRefusedError is the answer of a daemon that gives no status stream: the
// VM does not run, the boot asked for has ended, or the daemon is too old
// (helperipc.IsOldDaemon).
type WatchRefusedError struct{ Msg string }

func (e *WatchRefusedError) Error() string { return e.Msg }

// WatchStream is the status of one boot of a VM while it changes.
type WatchStream struct {
	c       net.Conn
	silence time.Duration
}

// OpenWatch asks the daemon for the status stream of the VM called name. With
// an instance, only of that boot.
func OpenWatch(socket, name, instance string, silence time.Duration) (*WatchStream, error) {
	c, err := net.DialTimeout("unix", socket, 5*time.Second)
	if err != nil {
		return nil, err
	}
	var resp helperipc.Response
	c.SetDeadline(time.Now().Add(time.Minute)) // a start of another VM can hold up the answer
	req := helperipc.Request{Op: helperipc.OpWatch, Name: name, ExpectedInstance: instance}
	if err = proto.WriteMax(c, TypeRequest, req, helperipc.MaxFrame); err == nil {
		err = ReadCLIResponse(c, &resp)
	}
	if err == nil && resp.Error != "" {
		err = &WatchRefusedError{resp.Error}
	}
	if err != nil {
		c.Close()
		return nil, err
	}
	c.SetDeadline(time.Time{})
	return &WatchStream{c: c, silence: silence}, nil
}

// Next waits for the next record. An error means that the stream was lost.
func (w *WatchStream) Next() (helperipc.WatchRecord, error) {
	w.c.SetReadDeadline(time.Now().Add(w.silence))
	var rec helperipc.WatchRecord
	err := proto.ReadMax(w.c, TypeWatch, &rec, helperipc.MaxFrame)
	return rec, err
}

// Close ends the stream. A Next under way returns with an error.
func (w *WatchStream) Close() error { return w.c.Close() }

// WatchTimedOut reports whether Next ended because the daemon sent nothing.
func WatchTimedOut(err error) bool {
	ne := net.Error(nil)
	return errors.As(err, &ne) && ne.Timeout()
}
