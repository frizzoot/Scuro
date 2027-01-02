package helper

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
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

// A reader that names the boot gets its last lines, and nothing of another one.
func TestFollowLogOfOneBoot(t *testing.T) {
	s := testServer(t)
	f := loggedVM(t, s, "demo", "boot1", 1000)
	f.WriteString("one\ntwo\nthree\n")
	first := helperipc.Request{Op: helperipc.OpLogs, Name: "demo", Owner: 1000, Lines: 2, Follow: &helperipc.LogPosition{Instance: "boot1"}}
	resp := s.Do(first)
	if resp.Error != "" || resp.Log != "two\nthree\n" || resp.Follow == nil || resp.Follow.Ended || resp.Follow.Offset != 14 {
		t.Fatalf("%+v, %+v", resp, resp.Follow)
	}
	f.WriteString("four\n")
	if resp := follow(t, s, "demo", 1000, resp.Follow.LogPosition); resp.Log != "four\n" {
		t.Errorf("then %q", resp.Log)
	}
	other := first
	other.Owner = 1001
	if resp := s.Do(other); resp.Log != "" || !strings.Contains(resp.Error, "another user") {
		t.Errorf("another user got %+v", resp)
	}
	delete(s.vms, "demo")
	if resp := s.Do(first); resp.Log != "three\nfour\n" || !resp.Follow.Ended {
		t.Errorf("after the end: %+v, %+v", resp, resp.Follow)
	}
	loggedVM(t, s, "demo", "boot2", 1000).WriteString("secret\n")
	if resp := s.Do(first); resp.Log != "" || resp.Follow != nil || !strings.Contains(resp.Error, "restarted or was replaced") {
		t.Errorf("after a new boot: %+v", resp)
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

// One line that is longer than a reply: its end is there, and says that its
// start is not.
func TestLongLine(t *testing.T) {
	for name, c := range map[string]struct{ text, end string }{
		"characters that JSON writes longer": {strings.Repeat("<", maxLogRead), "<<<"},
		"with an end":                        {strings.Repeat("<", maxLogRead) + "\n", "<<<\n"},
		"longer than a read":                 {strings.Repeat("é", maxLogRead) + "x", "ééx"},
		"after other lines":                  {"one\ntwo\n" + strings.Repeat("&", maxLogRead), "&&&"},
	} {
		s := testServer(t)
		f := loggedVM(t, s, "demo", "boot1", 0)
		f.WriteString(c.text)
		for _, at := range []*helperipc.LogPosition{nil, {}} {
			resp := s.Do(helperipc.Request{Op: helperipc.OpLogs, Name: "demo", Lines: 40, Follow: at})
			b, err := json.Marshal(resp)
			if err != nil || len(b) >= helperipc.MaxFrame || len(resp.Log) < 20000 {
				t.Errorf("%s: %d characters in a reply of %d bytes, %v", name, len(resp.Log), len(b), err)
			}
			log := strings.TrimSuffix(resp.Log, "\n")
			if !strings.HasPrefix(log, "…"+c.end[:2]) || !strings.HasSuffix(log, strings.TrimSuffix(c.end, "\n")) || strings.Contains(log, "?") {
				t.Errorf("%s: %.20q ... %q", name, log, log[len(log)-10:])
			}
		}
		// The next line follows directly.
		at := follow(t, s, "demo", 0, helperipc.LogPosition{}).Follow.LogPosition
		f.WriteString("next\n")
		if resp := follow(t, s, "demo", 0, at); resp.Log != "next\n" || resp.Follow.Lost {
			t.Errorf("%s: then %q, %+v", name, resp.Log, resp.Follow)
		}
	}
}

// Behind a gap, a zero that the guest wrote is text again. Only the zeros up to
// the first text belong to the gap, also when the file system cannot tell where
// a hole is.
func TestZerosBehindAGap(t *testing.T) {
	for name, gap := range map[string]func(*os.File){
		"hole":  func(f *os.File) { f.Truncate(1 << 16) },
		"zeros": func(f *os.File) { f.Write(make([]byte, 1<<16)) },
	} {
		s := testServer(t)
		f := loggedVM(t, s, "demo", "boot1", 0)
		gap(f)
		f.WriteAt([]byte("\x00\x00\x00first\x00\x00"), 1<<16)
		at := helperipc.LogPosition{Instance: "boot1", Offset: 10}
		resp := follow(t, s, "demo", 0, at)
		if resp.Log != "first??" || !resp.Follow.Lost {
			t.Fatalf("%s: %.50q, %+v", name, resp.Log, resp.Follow)
		}
		f.WriteAt([]byte("\x00more"), resp.Follow.Offset)
		if resp = follow(t, s, "demo", 0, resp.Follow.LogPosition); resp.Log != "?more" || resp.Follow.Lost {
			t.Errorf("%s: then %q, %+v", name, resp.Log, resp.Follow)
		}
		// The first read of the same log.
		if resp = follow(t, s, "demo", 0, helperipc.LogPosition{}); resp.Log != "first???more" {
			t.Errorf("%s: at first %.50q", name, resp.Log)
		}
	}
}

// All text comes, also when the VM has stopped with several replies to go and
// the limiter had emptied the log before.
func TestFollowStoppedVMToTheEnd(t *testing.T) {
	s := testServer(t)
	f := loggedVM(t, s, "demo", "boot1", 0)
	f.WriteString("first\n")
	at := follow(t, s, "demo", 0, helperipc.LogPosition{}).Follow.LogPosition
	f.WriteString(strings.Repeat("lost\n", 1000))
	f.Truncate(0)
	want := strings.Repeat("line\n", 20000)
	f.WriteString(want)
	delete(s.vms, "demo")
	got, lost, ended := "", 0, false
	for i := 0; !ended; i++ {
		if i > 100 {
			t.Fatal("no end")
		}
		resp := follow(t, s, "demo", 0, at)
		if resp.Follow.Lost {
			lost++
		}
		got += resp.Log
		at, ended = resp.Follow.LogPosition, resp.Follow.Ended
	}
	if got != want || lost != 1 {
		t.Fatalf("got %d bytes of %d, lost %d times", len(got), len(want), lost)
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

// A VM that QEMU could not start has no console text. Its log is what QEMU said.
func TestLogOfAFailedStart(t *testing.T) {
	s := testServer(t)
	f := loggedVM(t, s, "a", "i1", 1000)
	qemu := filepath.Join(s.cfg.LogDir, "a"+qemuLogExt)
	logs := func() string {
		r := s.Do(helperipc.Request{Op: helperipc.OpLogs, Name: "a"})
		if r.Error != "" {
			t.Fatal(r.Error)
		}
		return r.Log
	}
	if got := logs(); got != "" {
		t.Errorf("without a QEMU log: %q", got)
	}
	if err := os.WriteFile(qemu, []byte("Could not access KVM\x1b[2J: Permission denied\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if got := logs(); !strings.Contains(got, "Permission denied") || strings.Contains(got, "\x1b") {
		t.Errorf("failed start: %q", got)
	}
	// A reader that follows gets it at the end, once.
	early := follow(t, s, "a", 0, helperipc.LogPosition{})
	if early.Log != "" || early.Follow.Ended {
		t.Errorf("before the end: %q, %+v", early.Log, early.Follow)
	}
	vm := s.vms["a"]
	delete(s.vms, "a")
	for _, at := range []helperipc.LogPosition{{}, early.Follow.LogPosition} {
		if r := follow(t, s, "a", 0, at); !strings.Contains(r.Log, "Permission denied") || strings.Contains(r.Log, "\x1b") || !r.Follow.Ended {
			t.Errorf("from %+v: %q, %+v", at, r.Log, r.Follow)
		}
	}
	s.vms["a"] = vm
	fmt.Fprintln(f, "Linux")
	if got := logs(); got != "Linux\n" {
		t.Errorf("a VM that ran: %q", got)
	}
}

func TestKVMGroup(t *testing.T) {
	dir := t.TempDir()
	if got := kvmGid(filepath.Join(dir, "none"), 108); got != 108 {
		t.Errorf("no device: %d", got)
	}
	file := filepath.Join(dir, "file")
	if err := os.WriteFile(file, nil, 0o660); err != nil {
		t.Fatal(err)
	}
	if got := kvmGid(file, 108); got != 108 {
		t.Errorf("not a device: %d", got)
	}
	if os.Getuid() != 0 {
		t.Skip("the rest needs root to make a device")
	}
	dev := filepath.Join(dir, "kvm")
	if err := syscall.Mknod(dev, syscall.S_IFCHR|0o660, 10<<8|232); err != nil {
		t.Skip(err)
	}
	for _, c := range []struct {
		uid, gid, want int
		mode           os.FileMode
	}{{0, 993, 993, 0o660}, {0, 0, 108, 0o660}, {1000, 993, 108, 0o660}, {0, 993, 108, 0o600}} {
		if err := os.Chown(dev, c.uid, c.gid); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dev, c.mode); err != nil {
			t.Fatal(err)
		}
		if got := kvmGid(dev, 108); got != c.want {
			t.Errorf("%+v: %d", c, got)
		}
	}
}

// Logs outlive their VM. Another user can create one with the same name, and
// must not read what the first one wrote.
func TestLogsStayWithTheirOwner(t *testing.T) {
	s := testServer(t)
	s.cfg.LogDir = t.TempDir()
	write := func(ext, text string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(s.cfg.LogDir, "web"+ext), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	read := func(owner int, follow bool) helperipc.Response {
		req := helperipc.Request{Op: helperipc.OpLogs, Name: "web", Owner: owner}
		if follow {
			req.Follow = &helperipc.LogPosition{}
		}
		return s.Do(req)
	}
	write(consoleExt, "secret\n")
	if r := read(1002, false); r.Log != "secret\n" {
		t.Errorf("a log without a record: %+v", r)
	}
	// Of a VM that is gone, only the record says whose log it is.
	gone := func(owner int) string {
		return s.Do(helperipc.Request{Op: helperipc.OpLogs, Name: "web", Owner: owner, RecordedOwner: true}).Log
	}
	if gone(1002) != "" {
		t.Error("gave a log without a record to somebody")
	}
	if err := s.recordLogOwner("web", 1001); err != nil {
		t.Fatal(err)
	}
	for _, follow := range []bool{false, true} {
		for owner, may := range map[int]bool{0: true, 1001: true, 1002: false, 100: false} {
			if r := read(owner, follow); (r.Error == "") != may || (r.Log == "secret\n") != may {
				t.Errorf("owner %d, follow %v: %+v", owner, follow, r)
			}
		}
	}
	if gone(1001) != "secret\n" || gone(1002) != "" {
		t.Error("the log of a VM that is gone did not go to its owner alone")
	}
	// A record that was not written completely names nobody.
	write(logOwnerExt, "")
	if r := read(1001, false); r.Error == "" {
		t.Errorf("an empty record: %+v", r)
	}
	if err := s.recordLogOwner("web", 1002); err != nil {
		t.Fatal(err)
	}
	if r := read(1002, false); r.Error != "" {
		t.Error(r.Error)
	}
	if r := s.Do(helperipc.Request{Op: helperipc.OpLogs, Name: "../web", Owner: 1001}); r.Error == "" {
		t.Error("accepted a path")
	}
}
