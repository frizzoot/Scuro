package cli

import (
	"os"
	"strings"
	"syscall"
	"testing"
)

func TestVsockHint(t *testing.T) {
	for err, want := range map[error]string{
		os.NewSyscallError("bind", syscall.EADDRINUSE):     "wsl --terminate",
		os.NewSyscallError("socket", syscall.EAFNOSUPPORT): "vhost_vsock",
	} {
		if got := vsockHint(err); !strings.Contains(got, want) {
			t.Errorf("%v: %q", err, got)
		}
	}
}
