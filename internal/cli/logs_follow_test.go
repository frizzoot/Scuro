package cli

import (
	"bytes"
	"os"
	"reflect"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"scuro/internal/helperipc"
)

func TestLogsFollow(t *testing.T) {
	pause, more := logPause, logPauseMore
	logPause, logPauseMore = time.Millisecond, time.Millisecond
	t.Cleanup(func() { logPause, logPauseMore = pause, more })

	at := func(offset int64) helperipc.LogPosition {
		return helperipc.LogPosition{Instance: "boot1", Offset: offset}
	}
	replies := []helperipc.Response{
		{Log: "one\nlogin: ", Follow: &helperipc.LogFollow{LogPosition: at(11)}},
		{Follow: &helperipc.LogFollow{LogPosition: at(11)}},
		{Log: "demo\npart", Follow: &helperipc.LogFollow{LogPosition: at(20), More: true}},
		{Log: "after\n", Follow: &helperipc.LogFollow{LogPosition: at(90), Lost: true}},
		{Log: "Power down", Follow: &helperipc.LogFollow{LogPosition: at(100), Ended: true}},
	}
	asked := make(chan helperipc.Request, len(replies)+1)
	next := make(chan helperipc.Response, len(replies))
	for _, r := range replies {
		next <- r
	}
	scriptedDaemon(t, func(r helperipc.Request) helperipc.Response { asked <- r; return <-next })
	var out, errs bytes.Buffer
	if code := run([]string{"logs", "-f", "-n", "7", "demo"}, &out, &errs); code != 0 {
		t.Fatalf("exit %d: %s", code, &errs)
	}
	if out.String() != "one\nlogin: demo\npart\nafter\nPower down\n" {
		t.Errorf("printed %q", &out)
	}
	if want := "Warning: Some text is missing here. The log grew too large, and Scuro removed its oldest part\n    Demo has stopped\n"; errs.String() != want {
		t.Errorf("messages %q", &errs)
	}
	close(asked)
	positions := []*helperipc.LogPosition{{}}
	for _, r := range replies[:len(replies)-1] {
		positions = append(positions, &r.Follow.LogPosition)
	}
	for i, p := range positions {
		want := helperipc.Request{Op: helperipc.OpLogs, Name: "demo", Follow: p}
		if i == 0 {
			want.Lines = 7
		}
		if got := <-asked; !reflect.DeepEqual(got, want) {
			t.Errorf("request %d: %+v", i, got)
		}
	}
}

// With an instance, the first request names it too. Without -f there is only one.
func TestLogsOfOneBoot(t *testing.T) {
	var asked []helperipc.Request
	scriptedDaemon(t, func(r helperipc.Request) helperipc.Response {
		asked = append(asked, r)
		return helperipc.Response{Log: "login: ", Follow: &helperipc.LogFollow{LogPosition: helperipc.LogPosition{Instance: "boot1", Offset: 7}, More: true}}
	})
	var out, errs bytes.Buffer
	if code := run([]string{"logs", "-n", "7", "-instance", "boot1", "demo"}, &out, &errs); code != 0 || out.String() != "login: \n" || errs.Len() != 0 {
		t.Errorf("exit %d, %q, %q", code, &out, &errs)
	}
	want := helperipc.Request{Op: helperipc.OpLogs, Name: "demo", Lines: 7, Follow: &helperipc.LogPosition{Instance: "boot1"}}
	if len(asked) != 1 || !reflect.DeepEqual(asked[0], want) {
		t.Errorf("asked %+v", asked)
	}
	if code := run([]string{"logs", "-instance", "", "demo"}, &out, &errs); code != 2 || len(asked) != 1 {
		t.Errorf("an empty instance: exit %d", code)
	}
}

func TestLogsFollowErrors(t *testing.T) {
	for name, c := range map[string]struct {
		reply helperipc.Response
		want  string
	}{
		"refused":      {helperipc.Response{Error: "demo belongs to alice, and only its owner or root may do that"}, "Error: Demo belongs to alice"},
		"old services": {helperipc.Response{Log: "text\n"}, "Error: The running Scuro services are older"},
	} {
		scriptedDaemon(t, func(helperipc.Request) helperipc.Response { return c.reply })
		var out, errs bytes.Buffer
		if code := run([]string{"logs", "-f", "demo"}, &out, &errs); code != 1 || out.Len() != 0 || !bytes.HasPrefix(errs.Bytes(), []byte(c.want)) {
			t.Errorf("%s: exit %d, %q, %q", name, code, &out, &errs)
		}
	}
}

// The daemon of alpha 1 closes the connection when a request has a field that it
// does not know. This is not a service that is down.
func TestLogsFollowAlpha1(t *testing.T) {
	var down atomic.Bool
	scriptedDaemon(t, func(r helperipc.Request) helperipc.Response {
		if r.Follow != nil || down.Load() {
			return helperipc.Response{Error: hangUp}
		}
		return helperipc.Response{Log: "text\n"}
	})
	for _, want := range []string{"Error: The running Scuro services are older than this command", "Error: Cannot reach the daemon"} {
		var out, errs bytes.Buffer
		if code := run([]string{"logs", "-f", "demo"}, &out, &errs); code != 1 || out.Len() != 0 || !bytes.HasPrefix(errs.Bytes(), []byte(want)) {
			t.Errorf("exit %d, %q, %q", code, &out, &errs)
		}
		down.Store(true)
	}
}

// Ctrl-C ends the output with a complete line.
func TestLogsFollowInterrupt(t *testing.T) {
	scriptedDaemon(t, func(helperipc.Request) helperipc.Response {
		return helperipc.Response{Log: "login: ", Follow: &helperipc.LogFollow{LogPosition: helperipc.LogPosition{Instance: "boot1", Offset: 7}}}
	})
	time.AfterFunc(200*time.Millisecond, func() { syscall.Kill(os.Getpid(), syscall.SIGINT) })
	var out, errs bytes.Buffer
	if code := run([]string{"logs", "-f", "demo"}, &out, &errs); code != 130 || out.String() != "login: \n" || errs.Len() != 0 {
		t.Errorf("exit %d, %q, %q", code, &out, &errs)
	}
}
