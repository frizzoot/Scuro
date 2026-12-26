package helper

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"scuro/internal/helperipc"
)

func diskUse(t *testing.T, path string) int64 {
	t.Helper()
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return st.Sys().(*syscall.Stat_t).Blocks * 512
}

func TestLimitLog(t *testing.T) {
	s := testServer(t)
	os.MkdirAll(s.cfg.LogDir, 0o711)
	path := filepath.Join(s.cfg.LogDir, "demo"+consoleExt)
	f, err := os.Create(path) // as QEMU does, at a position of its own
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	line := strings.Repeat("x", 1023) + "\n"
	block := bytes.Repeat([]byte(line), 1024)
	write := func(mib int) {
		for range mib {
			if _, err := f.Write(block); err != nil {
				t.Fatal(err)
			}
		}
		if err := f.Sync(); err != nil {
			t.Fatal(err)
		}
	}
	write(8)
	if err := limitLog(path); err != nil {
		t.Fatal(err)
	}
	if n := diskUse(t, path); n < 8<<20 {
		t.Fatalf("a small log was shortened to %d bytes", n)
	}
	s.vms["demo"] = &running{console: path}
	for range 3 {
		write(12)
		for _, p := range s.openLogs() {
			if err := limitLog(p); err != nil && !os.IsNotExist(err) {
				t.Fatal(err)
			}
		}
		if n := diskUse(t, path); n > maxLogDisk {
			t.Fatalf("the log takes %d bytes", n)
		}
	}
	f.WriteString("the last line\n")
	resp := s.Do(helperipc.Request{Op: helperipc.OpLogs, Name: "demo", Lines: 2})
	if resp.Error != "" || resp.Log != line+"the last line\n" {
		t.Fatalf("log: %.40q, %s", resp.Log, resp.Error)
	}

	// Space behind the end of the text goes, and the text stays.
	if err := syscall.Fallocate(int(f.Fd()), fallocKeepSize, 0, 200<<20); err == nil {
		if err := limitLog(path); err != nil || diskUse(t, path) > maxLogDisk {
			t.Fatalf("the log takes %d bytes, %v", diskUse(t, path), err)
		}
		if resp := s.Do(helperipc.Request{Op: helperipc.OpLogs, Name: "demo", Lines: 1}); resp.Log != "the last line\n" {
			t.Fatalf("log: %.40q, %s", resp.Log, resp.Error)
		}
	}

	// A file system without holes: the log starts again behind an empty part.
	if err := f.Truncate(0); err != nil {
		t.Fatal(err)
	}
	f.WriteString("after\n")
	if resp := s.Do(helperipc.Request{Op: helperipc.OpLogs, Name: "demo", Lines: 9}); resp.Log != "after\n" {
		t.Fatalf("log: %.40q, %s", resp.Log, resp.Error)
	}
}

func TestLimitLogFollowsNoLink(t *testing.T) {
	target := filepath.Join(t.TempDir(), "target")
	if err := os.WriteFile(target, make([]byte, maxLogDisk+1<<20), 0o600); err != nil {
		t.Fatal(err)
	}
	link := target + ".link"
	os.Symlink(target, link)
	if err := limitLog(link); err == nil || diskUse(t, target) < maxLogDisk {
		t.Fatalf("followed a link: %v", err)
	}
}
