package daemon

import (
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"scuro/internal/helperipc"
	"scuro/internal/proto"
)

func TestSlotsKeepUsersAndKindsApart(t *testing.T) {
	var s slots
	var free []func()
	fill := func(uid int, stream bool) (n int) {
		for {
			f, ok := s.take(uid, stream)
			if !ok {
				return n
			}
			n++
			free = append(free, f)
		}
	}
	if n := fill(1000, true); n != maxUserStreams {
		t.Fatalf("one user got %d streams", n)
	}
	if n := fill(1000, false); n != maxUserCalls {
		t.Fatalf("a user with all its streams open got %d calls", n)
	}
	if n := fill(1001, false); n != maxUserCalls {
		t.Fatalf("another user got %d calls", n)
	}
	for uid := 1002; uid < 1020; uid++ {
		fill(uid, false)
		fill(uid, true)
	}
	if s.total[false] != maxCalls || s.total[true] != maxStreams {
		t.Fatalf("all users together hold %v", s.total)
	}
	if n := fill(0, false); n != maxUserCalls {
		t.Fatalf("root got %d calls while the users hold all of theirs", n)
	}
	for _, f := range free {
		f()
		f() // giving a slot back twice counts once
	}
	if len(s.used) != 0 || s.total[false] != 0 || s.total[true] != 0 {
		t.Fatalf("left over: %v %v", s.used, s.total)
	}
}

// With every stream of a user open, the next one is refused with a reason and
// an ordinary request is still answered.
func TestOpenStreamsLeaveRoomForRequests(t *testing.T) {
	d, _ := newLife(t)
	d.Users = &Users{Fixed: map[int]bool{os.Getuid(): true}}
	d.NoOwners = true
	hold := make(chan struct{})
	entered := make(chan struct{}, maxUserStreams+1)
	d.PeerBridge = func(net.Conn) error { entered <- struct{}{}; <-hold; return nil }
	defer close(hold)
	sock := filepath.Join(t.TempDir(), "cli.sock")
	go d.ServeCLI(sock)
	open := func() (net.Conn, string) {
		t.Helper()
		var c net.Conn
		var err error
		for end := time.Now().Add(3 * time.Second); ; time.Sleep(time.Millisecond) {
			if c, err = net.Dial("unix", sock); err == nil || time.Now().After(end) {
				break
			}
		}
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		c.SetDeadline(time.Now().Add(5 * time.Second))
		if err := proto.WriteMax(c, TypeRequest, helperipc.Request{Op: helperipc.OpPeerBridge}, helperipc.MaxFrame); err != nil {
			t.Fatal(err)
		}
		var r helperipc.Response
		if err := proto.ReadMax(c, TypeResponse, &r, helperipc.MaxFrame); err != nil {
			t.Fatal(err)
		}
		return c, r.Error
	}
	for i := range maxUserStreams {
		if _, e := open(); e != "" {
			t.Fatalf("stream %d: %s", i, e)
		}
		<-entered
	}
	if _, e := open(); e != errTooManyStreams.Error() {
		t.Fatalf("one stream too many: %q", e)
	}
	r, err := CallTimeout(sock, helperipc.Request{Op: helperipc.OpPeerStatus}, 5*time.Second)
	if err != nil || r.Error != "" {
		t.Fatalf("an ordinary request: %+v, %v", r, err)
	}
}
