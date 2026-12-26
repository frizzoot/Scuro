package cli

import (
	"errors"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"

	"scuro/internal/app"
	"scuro/internal/firewall"
)

func TestPeerSetupInstallLayoutsAndRollback(t *testing.T) {
	for _, bin := range []string{"/usr/bin/scuro", "/usr/local/bin/scuro"} {
		t.Run(filepath.Dir(bin), func(t *testing.T) {
			dir := t.TempDir()
			s := peerSetup{dropin: filepath.Join(dir, "units", "80-scuro-peers.conf"), disabled: filepath.Join(dir, "peers.disabled")}
			if err := os.WriteFile(s.disabled, []byte{}, 0644); err != nil {
				t.Fatal(err)
			}
			for _, file := range []string{"peer-identity.key", "peer-identity.pub", "peers.json"} {
				if err := os.WriteFile(filepath.Join(dir, file), []byte("unchanged"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			failRefresh := false
			enabled, active := false, false
			s.system = func(args ...string) (string, error) {
				switch args[0] {
				case "show":
					if args[2] == "LoadState" {
						return "loaded", nil
					}
					cmd := bin + " daemon"
					if b, err := os.ReadFile(s.dropin); err == nil {
						if string(b) == peerUnit(bin, true) {
							cmd += " -peers"
						} else if string(b) != peerUnit(bin, false) {
							return "", errors.New("unexpected drop-in")
						}
					}
					return "{ path=" + bin + " ; argv[]=" + cmd + " ; }", nil
				case "is-active":
					if active {
						return "active", nil
					}
					return "inactive", nil
				case "is-enabled":
					if enabled {
						return "enabled", nil
					}
					return "disabled", nil
				case "enable", "disable":
					enabled = args[0] == "enable"
					if args[1] == "--now" {
						active = enabled
					}
				case "stop", "start":
					active = args[0] == "start"
				case "restart":
					if args[1] == peerRefresh && failRefresh {
						failRefresh = false
						return "", errors.New("injected refresh failure")
					}
				}
				return "", nil
			}
			s.verify = func(on bool) error {
				if active != on || enabled != on {
					return errors.New("watcher mismatch")
				}
				return nil
			}
			for _, on := range []bool{true, true, false, true} {
				if err := s.configure(on); err != nil {
					t.Fatal(err)
				}
				_, err := os.Stat(s.disabled)
				if os.IsNotExist(err) != on {
					t.Fatal("marker mismatch")
				}
			}
			failRefresh = true
			if err := s.configure(false); err == nil {
				t.Fatal("did not detect refresh failure")
			}
			if !enabled || !active {
				t.Fatal("watcher state lost")
			}
			if b, _ := os.ReadFile(s.dropin); string(b) != peerUnit(bin, true) {
				t.Fatal("unit rollback failed")
			}
			if _, err := os.Stat(s.disabled); !os.IsNotExist(err) {
				t.Fatal("disable marker left behind")
			}
			for _, file := range []string{"peer-identity.key", "peer-identity.pub", "peers.json"} {
				if b, _ := os.ReadFile(filepath.Join(dir, file)); string(b) != "unchanged" {
					t.Fatal(file)
				}
			}
		})
	}
}
func TestPeeringRefusesCustomService(t *testing.T) {
	for _, cmd := range []string{"argv[]=/usr/bin/scuro daemon -no-inspect ;", "argv[]=/opt/bin/scuro daemon ;", "argv[]=/usr/bin/scuro daemon ; argv[]=/usr/bin/other ;"} {
		if _, _, err := stockDaemon(cmd); err == nil {
			t.Fatal(cmd)
		}
	}
	if !strings.Contains(pingHint("Host key verification failed"), "fingerprint") {
		t.Fatal("no SSH trust guidance")
	}
}
func TestPeerFirewallEntryExactPort(t *testing.T) {
	table := "table inet scuro { set peers4 { elements = { 192.0.2.21 . 220, 192.0.2.22 . 22 } } }"
	ep := firewall.Endpoint{Addr: netip.MustParseAddr("192.0.2.21"), Port: 22}
	if app.PeerElement(table, ep) {
		t.Fatal("prefix matched")
	}
	ep.Port = 220
	if !app.PeerElement(table, ep) {
		t.Fatal("missing endpoint")
	}
}

func TestPeerSetupInterrupted(t *testing.T) {
	if path := os.Getenv("SCURO_TEST_PEER_MARKER"); path != "" {
		rollback := false
		failed := errors.New("injected failure")
		err := withPeerSetupMarker(path, func() error {
			defer func() { rollback = true }()
			// A thread gets its own signals before its call returns. Those of the
			// process can arrive after the end of this function.
			runtime.LockOSThread()
			defer runtime.UnlockOSThread()
			for _, sig := range []syscall.Signal{syscall.SIGINT, syscall.SIGHUP, syscall.SIGTERM} {
				if err := syscall.Tgkill(os.Getpid(), syscall.Gettid(), sig); err != nil {
					return err
				}
			}
			if _, err := os.Stat(path); err != nil {
				return err
			}
			return failed
		})
		if err != failed || !rollback {
			t.Fatalf("rollback=%v err=%v", rollback, err)
		}
		return
	}
	path := filepath.Join(t.TempDir(), "marker")
	cmd := exec.Command(os.Args[0], "-test.run=^TestPeerSetupInterrupted$")
	cmd.Env = append(os.Environ(), "SCURO_TEST_PEER_MARKER="+path)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, output)
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("marker left after interrupt: %v", err)
	}
}
