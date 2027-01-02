package cli

import (
	"bytes"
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

// A new Debian machine with host ssh and no key in ~/.ssh is refused before
// the daemon is asked to save or start it: the machine would have no login.
func TestCreateRefusesALoginImageWithoutAnSSHKey(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "scuro-create-")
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
	started := make(chan helperipc.Request, 4)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			var req helperipc.Request
			if proto.ReadMax(c, daemon.TypeRequest, &req, helperipc.MaxFrame) == nil {
				resp := helperipc.Response{}
				switch req.Op {
				case helperipc.OpImages:
					resp.Images = []helperipc.ImageInfo{{Name: "debian", NeedsLogin: true}}
				case helperipc.OpStartPlan:
					resp.StartPlan = &helperipc.StartPlan{Name: "deb", Image: "debian", VaultMiB: 8192, ExistingVaultMiB: 8192}
				case helperipc.OpStart:
					started <- req
					resp.VMs = []helperipc.VMInfo{{Name: "deb", Image: "debian", State: helperipc.StateRunning, Instance: "b0b0"}}
				case helperipc.OpCreate, helperipc.OpStartSaved:
					started <- req
					resp.Error = "test: only one step saves and starts"
				}
				proto.WriteMax(c, daemon.TypeResponse, resp, helperipc.MaxFrame)
			}
			c.Close()
		}
	}()
	t.Setenv("HOME", t.TempDir())
	pol := filepath.Join(t.TempDir(), "debian.json")
	src, err := os.ReadFile("../../images/debian/policy.json")
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(pol, src, 0o644)
	var out, errb bytes.Buffer
	if rc := createCmd([]string{"-start", "-hostname", "deb", "-from", pol, "-image", "debian", "Debian"}, &out, &errb); rc != 1 {
		t.Fatalf("rc %d: %s%s", rc, out.String(), errb.String())
	}
	if !strings.Contains(errb.String(), "ssh-keygen -t ed25519") {
		t.Errorf("refusal does not say how to make a key:\n%s", errb.String())
	}
	select {
	case <-started:
		t.Fatal("the daemon was asked to start the VM")
	default:
	}

	// A kept vault has its keys already, so the VM starts.
	out.Reset()
	errb.Reset()
	if rc := createCmd([]string{"-start", "-reuse-vault", "-hostname", "deb", "-from", pol, "-image", "debian", "Debian"}, &out, &errb); rc != 0 {
		t.Fatalf("with a kept vault: rc %d\n%s%s", rc, out.String(), errb.String())
	}
	if !strings.Contains(errb.String(), "the existing vault already accepts") || !strings.Contains(out.String(), "Started deb") {
		t.Errorf("with a kept vault:\n%s%s", out.String(), errb.String())
	}
	select {
	case req := <-started:
		if req.Op != helperipc.OpStart || !req.ReuseVault || len(req.LoginKeys) != 0 {
			t.Errorf("the start: %+v", req)
		}
	default:
		t.Error("the daemon was not asked to start the VM")
	}
}
