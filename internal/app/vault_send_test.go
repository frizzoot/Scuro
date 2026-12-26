package app

import (
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"scuro/internal/daemon"
	"scuro/internal/helperipc"
	"scuro/internal/proto"
)

type endless struct{}

func (endless) Read(p []byte) (int, error) { return len(p), nil }

func TestSendVaultWaitsForTheAnswer(t *testing.T) {
	old := helperipc.VaultIdle
	helperipc.VaultIdle = 200 * time.Millisecond
	t.Cleanup(func() { helperipc.VaultIdle = old })
	dir, err := os.MkdirTemp("", "sv")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	send := func(t *testing.T, backup io.Reader, serve func(*net.UnixConn)) (*helperipc.Response, error) {
		t.Helper()
		path := filepath.Join(dir, "s")
		l, err := net.Listen("unix", path)
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			c, err := l.Accept()
			if err != nil {
				return
			}
			defer c.Close()
			serve(c.(*net.UnixConn))
		}()
		defer func() { l.Close(); <-done }()
		c, err := net.Dial("unix", path)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		return sendVault(c, backup)
	}
	answer := func(c net.Conn, msg string) {
		proto.WriteMax(c, daemon.TypeResponse, helperipc.Response{Error: msg}, helperipc.MaxFrame)
	}

	resp, err := send(t, io.LimitReader(endless{}, 1000), func(c *net.UnixConn) {
		n, _ := io.Copy(io.Discard, c)
		time.Sleep(600 * time.Millisecond) // the helper writes the vault to its disk
		if n != 1000 {
			answer(c, "incomplete")
			return
		}
		answer(c, "")
	})
	if err != nil || resp.Error != "" {
		t.Fatalf("a slow restore: %v %v", resp, err)
	}

	resp, err = send(t, endless{}, func(c *net.UnixConn) {
		io.ReadFull(c, make([]byte, 1))
		answer(c, "no space")
	})
	if err != nil || resp.Error != "no space" {
		t.Fatalf("a refused restore: %v %v", resp, err)
	}

	if _, err = send(t, endless{}, func(c *net.UnixConn) {}); err == nil {
		t.Fatal("a lost connection counts as restored")
	}
}
