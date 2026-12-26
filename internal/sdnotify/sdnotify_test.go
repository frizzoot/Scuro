package sdnotify

import (
	"net"
	"os"
	"path/filepath"
	"testing"
)

func TestReady(t *testing.T) {
	path := filepath.Join(t.TempDir(), "notify")
	l, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: path, Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	t.Setenv("NOTIFY_SOCKET", path)
	if err := Ready(); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64)
	n, err := l.Read(buf)
	if err != nil || string(buf[:n]) != "READY=1" {
		t.Fatalf("got %q %v", buf[:n], err)
	}
	if _, set := os.LookupEnv("NOTIFY_SOCKET"); set {
		t.Error("NOTIFY_SOCKET is still set for child processes")
	}
	// Not started by systemd: nothing to do.
	if err := Ready(); err != nil {
		t.Fatal(err)
	}
	// systemd gives an absolute path or an abstract socket, never this.
	t.Chdir(filepath.Dir(path))
	t.Setenv("NOTIFY_SOCKET", "notify")
	if err := Ready(); err == nil {
		t.Error("a relative path was accepted")
	}
}
