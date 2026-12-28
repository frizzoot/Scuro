package cli

import (
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"scuro/internal/app"
	"scuro/internal/firewall"
	"scuro/internal/imagebuild"
	"scuro/internal/term"
)

var firewallEditUsage = usageOf("firewall")

// The installer records disabled peering separately so older builds can still
// read firewall.json. A read error must not add exceptions.
func configuredPeerEndpoints(settingsPath, peersDir string) []firewall.Endpoint {
	_, err := os.Lstat(filepath.Join(filepath.Dir(settingsPath), "peers.disabled"))
	if !errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return firewall.PeerEndpoints(peersDir)
}

// FirewallEditCmd runs edits under one privileged lock shared with peer refresh.
func FirewallEditCmd(verb string, args []string, stdout, stderr io.Writer) int {
	if verb == "ls" {
		return firewallEdit(verb, args, firewall.SettingsPath, firewall.RulesPath, "/etc/resolv.conf", "", nil, stdout, stderr)
	}
	if os.Geteuid() != 0 {
		scuro := app.TrustedTool("scuro")
		if scuro == "" {
			term.UIErr(stderr, "Install Scuro before changing the host firewall")
			return 1
		}
		argv := append([]string{scuro, "firewall", verb}, args...)
		if err := (imagebuild.ExecRunner{Out: stdout, Err: stderr}).Run(imagebuild.Cmd{Argv: argv, Sudo: true}); err != nil {
			return 1
		}
		return 0
	}
	nft := app.TrustedTool("nft")
	if nft == "" {
		term.UIErr(stderr, "nft is not installed in a trusted system directory")
		return 1
	}
	lock, err := lockFirewall(firewall.SettingsPath)
	if err != nil {
		term.UIErr(stderr, term.ErrText(err))
		return 1
	}
	defer lock.Close()
	return firewallEdit(verb, args, firewall.SettingsPath, firewall.RulesPath, "/etc/resolv.conf", nft, firewallCommand, stdout, stderr)
}

func firewallEdit(verb string, args []string, settingsPath, rulesPath, resolv, nft string, run func(argv ...string) error, stdout, stderr io.Writer) int {
	s, err := firewall.LoadSettings(settingsPath)
	if err != nil {
		if os.IsNotExist(err) {
			term.UIErr(stderr, "the host firewall is not set up", "run packaging/install.sh first")
		} else {
			term.UIErr(stderr, term.ErrText(err))
		}
		return 1
	}
	if verb == "ls" {
		args, asJSON := jsonFlag(args)
		if len(args) != 0 {
			fmt.Fprint(stderr, firewallEditUsage)
			return 2
		}
		if asJSON {
			ports, ranges := s.HostPorts, s.Internal
			if ports == nil {
				ports = []int{}
			}
			if ranges == nil {
				ranges = []string{}
			}
			return writeJSONObject(stdout, stderr, map[string]any{"host_ports": ports, "internal_ranges": ranges})
		}
		fmt.Fprintf(stdout, "host ports   %s\n", joinOrNone(portStrings(s.HostPorts)))
		fmt.Fprintf(stdout, "private      %s\n", joinOrNone(s.Internal))
		return 0
	}
	if len(args) == 0 {
		fmt.Fprint(stderr, firewallEditUsage)
		return 2
	}
	allow := strings.HasPrefix(verb, "allow-")
	changed := false
	for _, a := range args {
		switch strings.TrimPrefix(strings.TrimPrefix(verb, "allow-"), "deny-") {
		case "host-port":
			n, err := strconv.Atoi(a)
			if err != nil {
				term.UIErr(stderr, fmt.Sprintf("%q is not a port number", a))
				return 1
			}
			var ok bool
			if s.HostPorts, ok = toggle(s.HostPorts, n, allow); ok {
				changed = true
			}
		case "internal":
			p, err := netip.ParsePrefix(a)
			if err != nil {
				term.UIErr(stderr, fmt.Sprintf("%q is not a range like 10.1.2.0/24", a))
				return 1
			}
			var ok bool
			if s.Internal, ok = toggle(s.Internal, p.Masked().String(), allow); ok {
				changed = true
			}
		}
	}
	rules, _, err := renderFirewall(s, settingsPath, resolv, app.FirewallPeersDir)
	if err != nil {
		term.UIErr(stderr, term.ErrText(err))
		return 1
	}
	var previous []byte
	if changed {
		previous, err = os.ReadFile(settingsPath)
		if err == nil {
			err = replaceFirewallFile(settingsPath, previous, s.JSON())
		}
		if err != nil {
			term.UIErr(stderr, term.ErrText(err))
			return 1
		}
	}
	if err := applyFirewallRules(rulesPath, nft, rules, run); err != nil {
		if changed {
			rollback := replaceFirewallFile(settingsPath, s.JSON(), previous)
			if rollback != nil || firewallRefresh(settingsPath, rulesPath, resolv, app.FirewallPeersDir, nft, run, io.Discard, stderr) != 0 {
				term.UIErr(stderr, fmt.Sprintf("firewall update failed: %v. Recovery needs attention: %v", err, rollback), "Run sudo scuro firewall refresh before using Scuro")
				return 1
			}
		}
		term.UIErr(stderr, fmt.Sprintf("firewall update failed: %v", err), "Retry the command after correcting the reported problem")
		return 1
	}
	if !changed {
		term.UINote(stdout, "The saved settings did not change. The firewall rules were applied again")
	} else {
		term.UIOK(stdout, "Updated the firewall")
		term.UIRows(stdout, [2]string{"Host ports", joinOrNone(portStrings(s.HostPorts))}, [2]string{"Private ranges", joinOrNone(s.Internal)})
	}
	return 0
}

func lockFirewall(settingsPath string) (*os.File, error) {
	return lockFile(filepath.Join(filepath.Dir(settingsPath), ".firewall.lock"))
}

// lockFile waits for the lock at path, which stays in place. A lock on the
// settings file itself would not hold: each change replaces that file.
func lockFile(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

func replaceFirewallFile(path string, previous, desired []byte) error {
	actual, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if string(actual) != string(previous) {
		return fmt.Errorf("firewall settings changed outside the lock: %s", path)
	}
	f, err := stageFirewallFile(path, desired)
	if err != nil {
		return err
	}
	defer os.Remove(f)
	if err := os.Rename(f, path); err != nil {
		return err
	}
	return syncDir(filepath.Dir(path))
}

// toggle adds v to list or removes it, and says whether the list changed.
func toggle[T comparable](list []T, v T, add bool) ([]T, bool) {
	for i, x := range list {
		if x == v {
			if add {
				return list, false
			}
			return append(list[:i:i], list[i+1:]...), true
		}
	}
	if !add {
		return list, false
	}
	return append(list, v), true
}

func portStrings(p []int) []string {
	out := make([]string, len(p))
	for i, n := range p {
		out[i] = strconv.Itoa(n)
	}
	return out
}

func joinOrNone(l []string) string {
	if len(l) == 0 {
		return "none"
	}
	return strings.Join(l, ", ")
}
