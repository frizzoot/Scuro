package helper

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"scuro/internal/helperipc"
)

// trap is a socket outside the VM's run directory that reports connections.
func trap(t *testing.T) (path string, reached chan struct{}) {
	t.Helper()
	path = filepath.Join(t.TempDir(), "host.sock")
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	reached = make(chan struct{}, 8)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			reached <- struct{}{}
			c.Close()
		}
	}()
	return path, reached
}

func TestDialVMAcceptsOnlyTheVMsOwnSocket(t *testing.T) {
	uid := os.Getuid()
	host, reached := trap(t)
	run := t.TempDir()
	link, file := filepath.Join(run, "qmp.sock"), filepath.Join(run, "file")
	if err := os.Symlink(host, link); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	linkedDir := filepath.Join(run, "dir")
	if err := os.Symlink(filepath.Dir(host), linkedDir); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		path string
		uid  int
	}{
		"link to a host socket":    {link, uid},
		"regular file":             {file, uid},
		"linked run directory":     {filepath.Join(linkedDir, "host.sock"), uid},
		"socket of another user":   {host, uid + 1},
		"missing":                  {filepath.Join(run, "none"), uid},
		"link through a qmp quit":  {link, uid},
		"link through a qmp probe": {link, uid},
	} {
		var err error
		switch name {
		case "link through a qmp quit":
			err = qmpQuit(c.path, c.uid, time.Second)
		case "link through a qmp probe":
			err = (&qemuProcess{}).waitReady(c.path, c.uid, time.Second)
		default:
			_, err = dialVM(c.path, c.uid, time.Second)
		}
		if err == nil {
			t.Errorf("%s: connected", name)
		}
		if missing := errors.Is(err, os.ErrNotExist); missing != (name == "missing") {
			t.Errorf("%s: missing=%v: %v", name, missing, err)
		}
	}
	select {
	case <-reached:
		t.Error("the helper connected to a socket outside the run directory")
	default:
	}
	c, err := dialVM(host, uid, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
}

func TestConsoleDoesNotFollowALink(t *testing.T) {
	s := testServer(t)
	host, reached := trap(t)
	link := filepath.Join(t.TempDir(), "console.sock")
	if err := os.Symlink(host, link); err != nil {
		t.Fatal(err)
	}
	s.vms["vm"] = &running{consoleSock: link, uid: os.Getuid(), ready: true, info: helperipc.VMInfo{Name: "vm"}}
	cli, resp := consoleReply(t, s, helperipc.Request{Op: helperipc.OpConsole, Name: "vm"})
	cli.Close()
	if resp.Error == "" {
		t.Error("the console opened through a link")
	}
	select {
	case <-reached:
		t.Error("the helper connected the console to a host socket")
	default:
	}
}
