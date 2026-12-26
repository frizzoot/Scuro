package helper

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"scuro/internal/helperipc"
)

// loggedVM is a VM whose console log the test writes as QEMU does, at a
// position of its own.
func loggedVM(t *testing.T, s *Server, name, instance string, owner int) *os.File {
	t.Helper()
	if err := os.MkdirAll(s.cfg.LogDir, 0o711); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(s.cfg.LogDir, name+consoleExt)
	s.consoles[name] = consoleBoot{instance, owner}
	os.Remove(path)
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	s.vms[name] = &running{console: path, info: helperipc.VMInfo{Name: name, Instance: instance}}
	return f
}

// follow asks once from at on and returns the reply.
func follow(t *testing.T, s *Server, name string, owner int, at helperipc.LogPosition) helperipc.Response {
	t.Helper()
	resp := s.Do(helperipc.Request{Op: helperipc.OpLogs, Name: name, Owner: owner, Follow: &at})
	if resp.Error == "" && resp.Follow == nil {
		t.Fatal("no position in the reply")
	}
	return resp
}

func TestFollowLog(t *testing.T) {
	s := testServer(t)
	f := loggedVM(t, s, "demo", "boot1", 1000)
	f.WriteString("one\ntwo\nlogin: \xc3") // a prompt, and the first half of a character
	resp := s.Do(helperipc.Request{Op: helperipc.OpLogs, Name: "demo", Lines: 2, Follow: &helperipc.LogPosition{}})
	if resp.Error != "" || resp.Log != "two\nlogin: " || resp.Follow.Instance != "boot1" || resp.Follow.Ended || resp.Follow.More {
		t.Fatalf("first: %q, %+v, %s", resp.Log, resp.Follow, resp.Error)
	}
	at := resp.Follow.LogPosition
	for _, step := range []struct{ write, want string }{
		{"", ""},
		{"\xa9\r\n", "é\n"},
		{"\x1b[31mred\x00", "?[31mred?"}, // no log was cut, so a zero is what the guest wrote
		{"\xe2\x82", ""},
		{"x\n", "??x\n"},
	} {
		f.WriteString(step.write)
		resp := follow(t, s, "demo", 1000, at)
		if resp.Error != "" || resp.Log != step.want || resp.Follow.Lost || resp.Follow.Ended {
			t.Fatalf("after %q: %q, %+v, %s", step.write, resp.Log, resp.Follow, resp.Error)
		}
		at = resp.Follow.LogPosition
	}
	if resp := follow(t, s, "demo", 1001, at); !strings.Contains(resp.Error, "another user") || resp.Log != "" {
		t.Fatalf("another user got %+v", resp)
	}

	// The last text comes after the end, with a character that stays cut.
	f.WriteString("bye\xc3")
	delete(s.vms, "demo")
	resp = follow(t, s, "demo", 0, at)
	if resp.Log != "bye?" || !resp.Follow.Ended {
		t.Fatalf("at the end: %q, %+v, %s", resp.Log, resp.Follow, resp.Error)
	}
	if resp := s.Do(helperipc.Request{Op: helperipc.OpLogs, Name: "demo", Lines: 1, Follow: &helperipc.LogPosition{}}); !strings.HasSuffix(resp.Log, "bye?") || !resp.Follow.Ended {
		t.Fatalf("a stopped VM: %q, %+v, %s", resp.Log, resp.Follow, resp.Error)
	}

	// Nothing but a hole follows: that is not more text.
	st, _ := f.Stat()
	f.Truncate(st.Size() + 1<<20)
	at.Offset = st.Size() + 1<<16
	if resp := follow(t, s, "demo", 0, at); resp.Log != "" || resp.Follow.More || !resp.Follow.Ended {
		t.Fatalf("before a hole: %q, %+v, %s", resp.Log, resp.Follow, resp.Error)
	}

	// A new boot with the same name, of another user: none of its text.
	f = loggedVM(t, s, "demo", "boot2", 1001)
	f.WriteString(strings.Repeat("secret\n", 100))
	if resp := follow(t, s, "demo", 1000, at); resp.Log != "" || !resp.Follow.Ended || resp.Follow.Instance != "boot1" {
		t.Fatalf("after a new boot: %+v, %+v", resp, resp.Follow)
	}
}

// A guest that prints as fast as it can: every reply is bounded, and nothing
// is missing or doubled while the reader keeps up.
func TestFollowFastLog(t *testing.T) {
	s := testServer(t)
	f := loggedVM(t, s, "demo", "boot1", 0)
	resp := follow(t, s, "demo", 0, helperipc.LogPosition{})
	var want, got strings.Builder
	for i := range 40 {
		text := strings.Repeat(string(rune('a'+i%26))+"é<\n", 10000)
		want.WriteString(text)
		f.WriteString(text)
	}
	for {
		at := resp.Follow.LogPosition
		resp = follow(t, s, "demo", 0, at)
		if b, _ := json.Marshal(resp); len(b) >= helperipc.MaxFrame {
			t.Fatalf("a reply of %d bytes", len(b))
		}
		if resp.Follow.Lost || resp.Follow.More && resp.Follow.Offset <= at.Offset {
			t.Fatalf("%+v after %+v", resp.Follow, at)
		}
		got.WriteString(resp.Log)
		if !resp.Follow.More {
			break
		}
	}
	if got.String() != want.String() {
		t.Fatalf("got %d bytes of %d", got.Len(), want.Len())
	}
}

// The limiter gives up the start of a log, or all of it, before a slow reader
// has seen it.
func TestFollowShortenedLog(t *testing.T) {
	line := strings.Repeat("x", 1022) + "\n" // so that lines do not end at a block
	for name, cut := range map[string]func(*os.File) error{
		"start": func(f *os.File) error { return limitLog(f.Name()) },
		"all":   func(f *os.File) error { return f.Truncate(0) },
	} {
		t.Run(name, func(t *testing.T) {
			s := testServer(t)
			f := loggedVM(t, s, "demo", "boot1", 0)
			f.WriteString("first\n")
			at := follow(t, s, "demo", 0, helperipc.LogPosition{}).Follow.LogPosition
			f.WriteString(strings.Repeat(line, 17<<10))
			f.Sync()
			if err := cut(f); err != nil {
				t.Fatal(err)
			}
			if name == "all" {
				if resp := follow(t, s, "demo", 0, at); resp.Error != "" || resp.Log != "" || resp.Follow.Offset != at.Offset {
					t.Fatalf("an empty log: %q, %+v, %s", resp.Log, resp.Follow, resp.Error)
				}
			}
			f.WriteString("last\n")
			lost, text := 0, ""
			for more := true; more; {
				resp := follow(t, s, "demo", 0, at)
				if resp.Error != "" {
					t.Fatal(resp.Error)
				}
				if resp.Follow.Lost {
					lost++
				}
				text += resp.Log
				at, more = resp.Follow.LogPosition, resp.Follow.More
			}
			if lost != 1 || strings.Contains(text, "?") || !strings.HasSuffix(text, "last\n") || len(text) > keepLogDisk+len(line) {
				t.Fatalf("lost %d times, %d bytes, end %q", lost, len(text), text[max(0, len(text)-20):])
			}
		})
	}
}

func TestLogFitsIntoAReply(t *testing.T) {
	s := testServer(t)
	f := loggedVM(t, s, "demo", "boot1", 0)
	f.WriteString(strings.Repeat(strings.Repeat("<", 99)+"\n", 1000) + "last\n")
	for _, at := range []*helperipc.LogPosition{nil, {}} {
		resp := s.Do(helperipc.Request{Op: helperipc.OpLogs, Name: "demo", Lines: 1000, Follow: at})
		b, err := json.Marshal(resp)
		if err != nil || len(b) >= helperipc.MaxFrame || len(b) < helperipc.MaxFrame/2 {
			t.Fatalf("a reply of %d bytes, %v", len(b), err)
		}
		if !strings.HasPrefix(resp.Log, strings.Repeat("<", 99)+"\n") || !strings.HasSuffix(resp.Log, "last\n") {
			t.Fatalf("log: %.110q", resp.Log)
		}
	}
}

// A reader never sees text that is not of its boot, in whatever moment of a
// start it asks.
func TestFollowDuringStarts(t *testing.T) {
	s := testServer(t)
	loggedVM(t, s, "demo", "boot", 0)
	path := filepath.Join(s.cfg.LogDir, "demo"+consoleExt)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := range 3000 {
			boot := fmt.Sprint("boot", i)
			os.Remove(path)
			f, err := os.Create(path)
			if err != nil {
				t.Error(err)
				return
			}
			s.mu.Lock()
			s.consoles["demo"] = consoleBoot{boot, 0}
			s.vms["demo"] = &running{info: helperipc.VMInfo{Instance: boot}}
			s.mu.Unlock()
			f.WriteString(boot + "\n")
			f.Close()
		}
	}()
	for ended := false; ; {
		boot, _ := s.consoleBoot("demo")
		resp := s.Do(helperipc.Request{Op: helperipc.OpLogs, Name: "demo", Follow: &helperipc.LogPosition{Instance: boot.instance}})
		if resp.Log != boot.instance+"\n" && (resp.Log != "" || ended) {
			t.Errorf("%s got %q", boot.instance, resp.Log)
		}
		if ended {
			return
		}
		select {
		case <-done:
			ended = true
		default:
		}
	}
}
