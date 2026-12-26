package router

import (
	"bytes"
	"log/slog"
	"net"
	"strings"
	"testing"
)

// A panic while handling one guest's stream ends that stream only: the
// connection is closed, the panic is logged with its stack, and the caller
// (the daemon) keeps running.
func TestGuardContainsPanic(t *testing.T) {
	var logs bytes.Buffer
	r := &Router{Log: slog.New(slog.NewTextHandler(&logs, nil))}
	a, b := net.Pipe()
	defer b.Close()
	r.guard(a, "demo", "connect", func() { panic("boom") })
	if _, err := a.Write([]byte("x")); err == nil {
		t.Error("connection still open after a panic")
	}
	if out := logs.String(); !strings.Contains(out, "boom") || !strings.Contains(out, "demo") || !strings.Contains(out, "stack") {
		t.Errorf("panic not logged with its stack: %s", out)
	}
}

func TestGuardPassesNormalRuns(t *testing.T) {
	r := &Router{Log: slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil))}
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	ran := false
	r.guard(a, "demo", "connect", func() { ran = true })
	if !ran {
		t.Fatal("f not run")
	}
	go b.Read(make([]byte, 1))
	if _, err := a.Write([]byte("x")); err != nil {
		t.Errorf("guard closed a healthy connection: %v", err)
	}
}
