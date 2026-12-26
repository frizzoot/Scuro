package cli

import (
	"bytes"
	"net"
	"strings"
	"testing"

	"scuro/internal/daemon"
	"scuro/internal/helperipc"
	"scuro/internal/proto"
)

func TestDiskRemoveUnattended(t *testing.T) {
	var out, stderr bytes.Buffer
	removed := make(chan string, 2)
	vaultCLIBackend(t, func(c net.Conn, req helperipc.Request) {
		if req.Op == helperipc.OpDiskRemove {
			removed <- req.Name
		}
		proto.WriteMax(c, daemon.TypeResponse, helperipc.Response{}, helperipc.MaxFrame)
	})
	if rc := diskCmd([]string{"rm", "box"}, strings.NewReader("yes\n"), &out, &stderr); rc == 0 || !strings.Contains(stderr.String(), "-y") || len(removed) != 0 {
		t.Fatalf("unattended removal without flag: rc=%d, stderr=%s", rc, &stderr)
	}
	if rc := diskCmd([]string{"rm", "-y", "box"}, strings.NewReader(""), &out, &stderr); rc != 0 {
		t.Fatalf("explicit removal failed: %s", &stderr)
	}
	if len(removed) != 1 || <-removed != "box" {
		t.Fatal("expected exactly one removal request for box")
	}
}
