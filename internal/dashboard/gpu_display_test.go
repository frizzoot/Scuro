package dashboard

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"scuro/internal/app"
	"scuro/internal/daemon"
	"scuro/internal/helperipc"
	"scuro/internal/proto"
)

// fakeCardsDaemon answers every request with the given cards.
func fakeCardsDaemon(t *testing.T, cards []helperipc.GPUCard) {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "scuro-gpu-")
	if err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(dir, "d.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	old := app.DaemonSocket
	app.DaemonSocket = sock
	t.Cleanup(func() { app.DaemonSocket = old; l.Close(); os.RemoveAll(dir) })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				var req helperipc.Request
				if proto.ReadMax(c, daemon.TypeRequest, &req, helperipc.MaxFrame) != nil {
					return
				}
				proto.WriteMax(c, daemon.TypeResponse, helperipc.Response{Cards: cards}, helperipc.MaxFrame)
			}()
		}
	}()
}

func TestDashboardTakeRefusesWhenTheSelectedCardHasChangedState(t *testing.T) {
	fakeCardsDaemon(t, []helperipc.GPUCard{
		{Addr: "0000:01:00.0", State: helperipc.CardHeld},
		{Addr: "0000:02:00.0", State: helperipc.CardHost},
	})
	err := runGPUHandoff([]string{"start", "0000:01:00.0"})
	if err == nil || !strings.Contains(err.Error(), "0000:01:00.0 is not a card the host is using") {
		t.Fatalf("stale take request: %v", err)
	}
}
