package cli

import (
	"net"
	"strings"
	"testing"

	"scuro/internal/helperipc"
)

func TestNotRunningHint(t *testing.T) {
	vmCLIBackend(t, []helperipc.VMInfo{{Name: "box", State: helperipc.StateStopped}}, func(net.Conn, helperipc.Request) {})
	if got := notRunningHint("box"); !strings.Contains(got, "scuro logs box") {
		t.Error(got)
	}
	if got := notRunningHint("other"); got != "List running VMs: scuro ps" {
		t.Error(got)
	}
}
