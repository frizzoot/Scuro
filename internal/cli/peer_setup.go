package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"scuro/internal/app"
	"scuro/internal/daemon"
	"scuro/internal/helperipc"
	"scuro/internal/peer"
	"scuro/internal/term"
)

const peerWatcher = "scuro-firewall-refresh.path"
const peerRefresh = "scuro-firewall-refresh.service"

// Only reconstruct the two stock unit commands. Never interpolate systemd
// output, arbitrary flags or executable paths into a privileged drop-in.
func stockDaemon(command string) (string, bool, error) {
	_, args, ok := strings.Cut(command, "argv[]=")
	args, _, end := strings.Cut(args, ";")
	words := strings.Fields(args)
	if !ok || !end || strings.Count(command, "argv[]=") != 1 || len(words) < 2 || len(words) > 3 ||
		(words[0] != "/usr/bin/scuro" && words[0] != "/usr/local/bin/scuro") || words[1] != "daemon" ||
		(len(words) == 3 && words[2] != "-peers") {
		return "", false, errors.New("custom daemon command. Preserve its options and configure peering manually with systemctl edit scuro.service")
	}
	return words[0], len(words) == 3, nil
}

func peerUnit(bin string, on bool) string {
	cmd := "# Managed by scuro peer\n[Service]\nExecStart=\nExecStart=" + bin + " daemon"
	if on {
		cmd += " -peers"
	}
	return cmd + "\n"
}

type peerSetup struct {
	dropin, disabled string
	system           func(...string) (string, error)
	verify           func(bool) error
}

func setupFile(path string, data []byte) error {
	if data == nil {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return err
		}
	} else {
		tmp, err := stageFirewallFile(path, data)
		if err != nil {
			return err
		}
		defer os.Remove(tmp)
		if err := os.Rename(tmp, path); err != nil {
			return err
		}
	}
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

func readSetupFile(path string) ([]byte, error) {
	st, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() || st.Size() > 4096 {
		return nil, fmt.Errorf("unexpected file at %s", path)
	}
	return os.ReadFile(path)
}

func (s peerSetup) configure(on bool) (err error) {
	show := func() (string, bool, error) {
		value, err := s.system("show", "-p", "ExecStart", "--value", "scuro.service")
		if err != nil {
			return "", false, err
		}
		return stockDaemon(value)
	}
	bin, _, err := show()
	if err != nil {
		return err
	}
	for _, unit := range []string{peerWatcher, peerRefresh} {
		state, err := s.system("show", "-p", "LoadState", "--value", unit)
		if err != nil || strings.TrimSpace(state) != "loaded" {
			return fmt.Errorf("missing %s. Update the installed Scuro service units first", unit)
		}
	}
	if err := os.MkdirAll(filepath.Dir(s.dropin), 0755); err != nil {
		return err
	}
	prev, err := readSetupFile(s.dropin)
	if err != nil {
		return err
	}
	if prev != nil && string(prev) != peerUnit(bin, true) && string(prev) != peerUnit(bin, false) {
		return fmt.Errorf("preserving custom settings in %s", s.dropin)
	}
	marker, err := readSetupFile(s.disabled)
	if err != nil {
		return err
	}
	watcher, _ := s.system("is-enabled", peerWatcher)
	active, _ := s.system("is-active", peerWatcher)
	run := func(args ...string) error { _, err := s.system(args...); return err }
	// Stop refresh while changing its input. The service acquires the same
	// firewall lock as ordinary edits, and applies nft rules transactionally.
	defer func() {
		if err == nil {
			return
		}
		restore := "disable"
		if strings.TrimSpace(watcher) == "enabled" {
			restore = "enable"
		}
		resume := "stop"
		if strings.TrimSpace(active) == "active" {
			resume = "start"
		}
		if rollback := errors.Join(run("stop", peerWatcher), setupFile(s.dropin, prev), setupFile(s.disabled, marker), run("daemon-reload"), run("restart", peerRefresh), run(restore, peerWatcher), run(resume, peerWatcher), run("restart", "scuro.service")); rollback != nil {
			err = errors.Join(err, fmt.Errorf("could not fully restore the previous peer configuration: %w", rollback))
		}
	}()
	if err := run("stop", peerWatcher, peerRefresh); err != nil {
		return err
	}
	if err := setupFile(s.dropin, []byte(peerUnit(bin, on))); err != nil {
		return err
	}
	if err := run("daemon-reload"); err != nil {
		return err
	}
	got, enabled, err := show()
	if err != nil || got != bin || enabled != on {
		return errors.New("another service override conflicts with the requested peer setting")
	}
	var mark []byte
	action := "enable"
	if !on {
		mark = []byte{}
		action = "disable"
	}
	if err := setupFile(s.disabled, mark); err != nil {
		return err
	}
	if err := run(action, "--now", peerWatcher); err != nil {
		return err
	}
	if err := run("restart", peerRefresh); err != nil {
		return err
	}
	if err := run("restart", "scuro.service"); err != nil {
		return err
	}
	return s.verify(on)
}

func peerConfigure(on bool, args []string, stdout, stderr io.Writer) int {
	if len(args) != 0 {
		fmt.Fprint(stderr, peerUsage)
		return 2
	}
	if os.Geteuid() != 0 {
		term.UIErr(stderr, "Use sudo scuro peer enable or sudo scuro peer disable")
		return 1
	}
	if err := changePeerSetting(on); err != nil {
		term.UIErr(stderr, term.ErrText(err), "Check scuro doctor -peers and systemctl cat scuro.service")
		return 1
	}
	state := "disabled"
	if on {
		state = "enabled"
	}
	term.UIOK(stdout, "Peering %s. Existing identity and peer pins preserved", state)
	return 0
}

func changePeerSetting(on bool) error {
	ctl := app.TrustedTool("systemctl")
	if ctl == "" {
		return errors.New("systemctl is unavailable")
	}
	if helperipc.UpgradeInProgress() {
		return errors.New("another host change is in progress")
	}
	return withPeerSetupMarker(helperipc.PeerSetupMarker, func() error { return applyPeerSetting(ctl, on) })
}

// The marker blocks all starts. Keep the transaction, including any rollback
// and marker cleanup, alive if the terminal is interrupted or disconnected.
func withPeerSetupMarker(path string, apply func() error) (err error) {
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt, syscall.SIGHUP, syscall.SIGTERM)
	defer signal.Stop(signals)
	// Block new VM starts, then drain any admitted start before restarting
	// the router. The helper and its private identity stay in place.
	marker, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer func() {
		if removeErr := os.Remove(path); removeErr != nil {
			err = errors.Join(err, fmt.Errorf("could not unblock VM starts: %w", removeErr))
		}
	}()
	if err := marker.Close(); err != nil {
		return err
	}
	return apply()
}

func applyPeerSetting(ctl string, on bool) error {
	for _, path := range []string{"/run/scuro-upgrade-source", "/run/scuro-upgrade-package"} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			return errors.New("host upgrade in progress")
		}
	}
	resp, err := daemon.CallTimeout(daemon.DefaultSocket, helperipc.Request{Op: helperipc.OpUpgradeCheck}, 15*time.Second)
	if err != nil {
		return err
	}
	if resp.Error != "" {
		return errors.New(resp.Error)
	}
	if on {
		if err := app.CheckPeerIdentity(); err != nil {
			return err
		}
		if _, err := peer.LoadStore(app.FirewallPeersDir); err != nil {
			return err
		}
	}
	s := peerSetup{verify: waitPeerSetting, dropin: "/etc/systemd/system/scuro.service.d/80-scuro-peers.conf", disabled: "/etc/scuro/peers.disabled", system: func(args ...string) (string, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, ctl, args...)
		// Ctrl-C targets the entire foreground group, including systemctl.
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C", "SYSTEMD_PAGER="}
		data, err := cmd.CombinedOutput()
		if err != nil {
			return string(data), fmt.Errorf("systemctl %s: %w (%s)", strings.Join(args, " "), err, term.Clean(string(data)))
		}
		return string(data), nil
	}}
	return s.configure(on)
}

func waitPeerSetting(on bool) error {
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		got, err := app.RuntimePeerSetting()
		if err == nil && got == on {
			return nil
		}
		time.Sleep(250 * time.Millisecond)
	}
	return errors.New("daemon did not confirm the requested peering setting")
}
