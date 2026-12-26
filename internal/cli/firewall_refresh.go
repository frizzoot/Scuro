package cli

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"

	"scuro/internal/app"
	"scuro/internal/firewall"
	"scuro/internal/netrules"
	"scuro/internal/term"
)

// firewallRefreshCmd makes the ruleset again with the address and port of each
// paired host (peers.json) and loads it when it changed. A systemd path unit
// runs it as root whenever an administrator changes the peer list, so pairing needs
// no firewall command. Nothing is opened but those endpoints.
func firewallRefreshCmd(args []string, stdout, stderr io.Writer) int {
	if len(args) != 0 {
		fmt.Fprint(stderr, firewallEditUsage)
		return 2
	}
	if os.Geteuid() != 0 {
		term.UIErr(stderr, "This runs as root, from scuro-firewall-refresh.service", "Pairing a host already updates the firewall: scuro peer add")
		return 1
	}
	nft := app.TrustedTool("nft")
	if nft == "" {
		term.UIErr(stderr, "nft is not installed in a system directory")
		return 1
	}
	lock, err := lockFirewall(firewall.SettingsPath)
	if err != nil {
		term.UIErr(stderr, term.ErrText(err))
		return 1
	}
	defer lock.Close()
	return firewallRefresh(firewall.SettingsPath, firewall.RulesPath, "/etc/resolv.conf", app.FirewallPeersDir, nft, firewallCommand, stdout, stderr)
}

func firewallCommand(argv ...string) error {
	out, err := exec.Command(argv[0], argv[1:]...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s: %v: %s", argv[0], err, bytes.TrimSpace(out))
	}
	return nil
}

func firewallRefresh(settingsPath, rulesPath, resolv, peersDir, nft string, run func(argv ...string) error, stdout, stderr io.Writer) int {
	s, err := firewall.LoadSettings(settingsPath)
	if err != nil {
		term.UIErr(stderr, term.ErrText(err), "Run packaging/install.sh first")
		return 1
	}
	rules, peers, err := renderFirewall(s, settingsPath, resolv, peersDir)
	if err == nil {
		err = applyFirewallRules(rulesPath, nft, rules, run)
	}
	if err != nil {
		term.UIErr(stderr, term.ErrText(err))
		return 1
	}
	term.UIOK(stdout, "Updated the firewall for %d paired %s", peers, term.Plural(peers, "endpoint", "endpoints"))
	return 0
}

func renderFirewall(s *firewall.Settings, settingsPath, resolv, peersDir string) (string, int, error) {
	f, err := os.Open(resolv)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	dns, err := firewall.ParseResolvConf(f)
	if err != nil {
		return "", 0, err
	}
	cfg, err := s.Config(dns, netrules.HostNetworks())
	if err != nil {
		return "", 0, err
	}
	cfg.Peers = configuredPeerEndpoints(settingsPath, peersDir)
	rules, err := firewall.Render(cfg)
	return rules, len(cfg.Peers), err
}

func applyFirewallRules(path, nft, rules string, run func(...string) error) error {
	tmp, err := stageFirewallFile(path, []byte(rules))
	if err != nil {
		return err
	}
	defer os.Remove(tmp)
	if err := run(nft, "-c", "-f", tmp); err != nil {
		return err
	}
	// nft loads the rules as one transaction. Keep the previous file until
	// the running table has accepted the proposed rules.
	if err := run(nft, "-f", tmp); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	return syncDir(filepath.Dir(path))
}

// syncDir puts the names in dir on the disk, so that a renamed file survives a
// power cut.
func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	return errors.Join(d.Sync(), d.Close())
}

func stageFirewallFile(path string, data []byte) (string, error) {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".firewall-*")
	if err != nil {
		return "", err
	}
	_, writeErr := tmp.Write(data)
	err = errors.Join(writeErr, tmp.Chmod(0o644), tmp.Sync(), tmp.Close())
	if err != nil {
		os.Remove(tmp.Name())
		return "", err
	}
	return tmp.Name(), nil
}
