package cli

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"scuro/internal/helperipc"
)

func TestWatchNeedsItsOptions(t *testing.T) {
	scriptedDaemon(t, func(helperipc.Request) helperipc.Response {
		t.Error("the service was asked")
		return helperipc.Response{}
	})
	for _, args := range [][]string{{"web"}, {"-json"}, {"-json", "web", "db"}, {"-json", "-instance", "", "web"}, {"-json", "-instance", "a b", "web"}} {
		var out, errs bytes.Buffer
		if code := run(append([]string{"watch"}, args...), &out, &errs); code != 2 || out.Len() != 0 || !strings.Contains(errs.String(), "scuro watch -json [-stdin-cancel] [-instance ID] VM") {
			t.Errorf("%q: exit %d, %q, %q", args, code, &out, &errs)
		}
	}
}

func TestWatchErrors(t *testing.T) {
	watchRecords = []helperipc.WatchRecord{{Record: helperipc.WatchSnapshot, Name: "web"}}
	defer func(d time.Duration) { watchRecords, watchSilence = nil, d }(watchSilence)
	for name, c := range map[string]struct {
		reply helperipc.Response
		lines int
		want  string
	}{
		"old service":     {helperipc.Response{Error: `daemon: unknown op "watch"`}, 0, "Error: The running Scuro service is older than this command and has no status stream"},
		"stopped":         {helperipc.Response{Error: "web is not running. Only a running VM has a status stream"}, 0, "Error: Web is not running"},
		"service is down": {helperipc.Response{}, 1, "Error: The connection to the Scuro service was lost. web may still be running"},
	} {
		scriptedDaemon(t, func(helperipc.Request) helperipc.Response { return c.reply })
		var out, errs bytes.Buffer
		if code := run([]string{"watch", "-json", "web"}, &out, &errs); code != 1 || strings.Count(out.String(), "\n") != c.lines || !strings.HasPrefix(errs.String(), c.want) {
			t.Errorf("%s: exit %d, %q, %q", name, code, &out, &errs)
		}
	}
}

// The command ends when nobody reads its output any more.
func TestWatchReaderGone(t *testing.T) {
	watchRecords = []helperipc.WatchRecord{{Record: helperipc.WatchSnapshot}, {Record: helperipc.WatchHeartbeat}}
	defer func() { watchRecords = nil }()
	scriptedDaemon(t, func(helperipc.Request) helperipc.Response { return helperipc.Response{} })
	var errs bytes.Buffer
	gone := &goneWriter{}
	if code := run([]string{"watch", "-json", "web"}, gone, &errs); code != 1 || gone.n != 1 || errs.Len() != 0 {
		t.Errorf("exit %d after %d lines, %q", code, gone.n, &errs)
	}
}

type goneWriter struct{ n int }

func (w *goneWriter) Write([]byte) (int, error) { w.n++; return 0, errors.New("broken pipe") }

// With -stdin-cancel the command ends with the program that started it, also
// while the VM has nothing to report.
func TestStdinCancel(t *testing.T) {
	watchRecords, watchOpen = []helperipc.WatchRecord{{Record: helperipc.WatchSnapshot, Name: "web"}}, make(chan struct{})
	defer func(in io.Reader) { close(watchOpen); watchRecords, watchOpen, cancelStdin = nil, nil, in }(cancelStdin)
	scriptedDaemon(t, func(req helperipc.Request) helperipc.Response {
		if req.Op == helperipc.OpLogs {
			return helperipc.Response{Log: "login: ", Follow: &helperipc.LogFollow{LogPosition: helperipc.LogPosition{Instance: "a", Offset: 7}}}
		}
		return helperipc.Response{}
	})
	for _, args := range [][]string{{"watch", "-json", "-stdin-cancel", "web"}, {"logs", "-f", "-stdin-cancel", "web"}} {
		in, end := io.Pipe()
		cancelStdin = in
		out, done := &firstWrite{seen: make(chan struct{})}, make(chan int, 1)
		var errs bytes.Buffer
		go func() { done <- run(args, out, &errs) }()
		<-out.seen
		end.Close()
		select {
		case code := <-done:
			if code != 130 || errs.Len() != 0 {
				t.Errorf("%q: exit %d, %q", args, code, &errs)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("%q does not end", args)
		}
	}
	// A log that is not followed ends by itself.
	var out, errs bytes.Buffer
	if code := run([]string{"logs", "-stdin-cancel", "web"}, &out, &errs); code != 2 {
		t.Errorf("without -f: exit %d, %q", code, &errs)
	}
}

// firstWrite closes seen at the first write.
type firstWrite struct {
	once sync.Once
	seen chan struct{}
}

func (w *firstWrite) Write(p []byte) (int, error) {
	w.once.Do(func() { close(w.seen) })
	return len(p), nil
}
