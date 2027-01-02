package app

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"time"

	"scuro/internal/daemon"
	"scuro/internal/doctor"
	"scuro/internal/firewall"
	"scuro/internal/helperipc"
	"scuro/internal/kernelstore"
	"scuro/internal/term"
	"scuro/internal/upgrade"
)

// DoctorFinding is one check in `scuro doctor -json`.
type DoctorFinding struct {
	Level   string `json:"level"` // "ok", "warning" or "error"
	Message string `json:"message"`
	Hint    string `json:"hint,omitempty"`
	// Group is "required", "image-builds" or "optional".
	Group string `json:"group"`
}

// DoctorGroupKey is a group's value in DoctorFinding.Group.
func DoctorGroupKey(g doctor.Group) string {
	switch g {
	case doctor.ImageBuilds:
		return "image-builds"
	case doctor.Optional:
		return "optional"
	}
	return "required"
}

// DoctorResults runs every check of scuro doctor: the host's and the guest
// kernels', group by group. The dashboard's Doctor section shows the same list.
func DoctorResults(checkPeers bool) (doctor.Env, []doctor.Result) {
	env := doctor.Env{
		ToolDirs:     doctor.SystemDirs,
		CheckPeers:   checkPeers,
		PeerIdentity: CheckPeerIdentity,
		Run: func(name string, a ...string) string {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			out, _ := exec.CommandContext(ctx, name, a...).CombinedOutput()
			return string(out)
		},
		PackageManager: detectPackageManager(),
		Arch:           runtime.GOARCH,
		PageSize:       os.Getpagesize(),
	}
	if b, err := os.ReadFile("/proc/sys/kernel/osrelease"); err == nil {
		env.Kernel = strings.TrimSpace(string(b))
	}
	res := doctor.Run(env)
	if checkPeers {
		res = append(res, doctor.InGroup(doctor.Optional, peerRuntimeFindings(env))...)
	}
	store := kernelstore.New(KernelStoreDir, KernelKeysDir)
	type kernelResult struct {
		info *kernelstore.Info
		err  error
	}
	seenKernels := map[string]kernelResult{}
	selectedKernel := func(kind string) (*kernelstore.Info, error) {
		if r, ok := seenKernels[kind]; ok {
			return r.info, r.err
		}
		info, err := store.Current(kind)
		seenKernels[kind] = kernelResult{info, err}
		return info, err
	}
	res = append(res, KernelFindings(ListManagedKernels(KernelStoreDir, os.Getenv("SCURO_KERNEL"), selectedKernel))...)
	res = append(res, stateFindings(quietDaemon)...)
	res = append(res, doctor.InGroup(doctor.Optional, upgradeFindings(selectedKernel))...)
	// Each group together, in the order of doctor.Groups.
	slices.SortStableFunc(res, func(a, b doctor.Result) int {
		return slices.Index(doctor.Groups, a.GroupOf()) - slices.Index(doctor.Groups, b.GroupOf())
	})
	return env, res
}

// stateFindings asks the daemon for what it keeps and cannot use: the limits,
// saved VMs, secrets and a locked secret store. A host with no daemon to ask
// says nothing here: doctor checks the host, and a missing daemon shows in
// other places.
func stateFindings(be Backend) []doctor.Result {
	var out []doctor.Result
	resp, err := be(helperipc.Request{Op: helperipc.OpLimits})
	if err != nil {
		return nil
	}
	if strings.Contains(resp.Error, "cannot read the limits") {
		out = append(out, doctor.Result{Level: doctor.Bad, Group: doctor.Required, Msg: "No VM can start: " + term.ErrText(errors.New(resp.Error)),
			Hint: "See: scuro limits show"})
	}
	unread := func(req helperipc.Request) *helperipc.Response {
		resp, err := be(req)
		if err != nil || resp.Error != "" {
			return &helperipc.Response{}
		}
		for _, u := range resp.Unread {
			out = append(out, doctor.Result{Level: doctor.Warn, Group: doctor.Optional, Msg: term.UpperFirst(u.Problem)})
		}
		return resp
	}
	unread(helperipc.Request{Op: helperipc.OpList, All: true, SkipHealth: true})
	if unread(helperipc.Request{Op: helperipc.OpSecretListTyped}).SecretsLocked {
		out = append(out, doctor.Result{
			Level: doctor.Warn, Group: doctor.Optional,
			Msg:  "The secret store is locked, so VMs that use a secret cannot start",
			Hint: "Put the Secure Boot settings back, or start a new store with: sudo scuro secret reset",
		})
	}
	return out
}

// upgradeFindings compares the kernels, images and VMs with the installed Scuro,
// without a question to kernel.org. It says nothing without a daemon, and nothing
// to root, who has other keys and builds than the user of the VMs.
func upgradeFindings(selected func(string) (*kernelstore.Info, error)) []doctor.Result {
	if os.Geteuid() == 0 {
		return nil
	}
	f, err := ReadUpgradeFacts(UpgradeDeps{Be: quietDaemon, Offline: true, Selected: selected})
	if err != nil {
		return nil
	}
	return outdatedFindings(upgrade.Make(f.Facts, upgrade.Options{}))
}

func quietDaemon(req helperipc.Request) (*helperipc.Response, error) {
	return daemon.CallTimeout(DaemonSocket, req, 10*time.Second)
}

func outdatedFindings(p upgrade.Plan) []doctor.Result {
	var names []string
	for _, i := range p.Items {
		if i.State == upgrade.Outdated {
			names = append(names, UpgradeLabel(i))
		}
	}
	if len(names) == 0 {
		return []doctor.Result{{Level: doctor.OK, Msg: "No kernel, image or VM is known to be out of date"}}
	}
	n := len(names)
	if n > 5 {
		names = append(names[:4], fmt.Sprintf("and %d more", n-4))
	}
	return []doctor.Result{{Level: doctor.Warn, Msg: fmt.Sprintf("%d %s out of date: %s", n, term.Plural(n, "component is", "components are"), strings.Join(names, ", ")),
		Hint: "Compare and upgrade them: scuro upgrade"}}
}

func CheckPeerIdentity() error {
	resp, err := daemon.CallTimeout(DaemonSocket, helperipc.Request{Op: helperipc.OpPeerIdentity}, 3*time.Second)
	if err != nil {
		return err
	}
	if resp.Error != "" {
		return errors.New(resp.Error)
	}
	public, err := HostKey()
	if err != nil {
		return err
	}
	if resp.PeerIdentity == nil || !bytes.Equal(public, resp.PeerIdentity.Public) {
		return errors.New("the published public key differs from the running helper's identity")
	}
	return nil
}

func detectPackageManager() string {
	for _, p := range [][2]string{{"apt-get", "apt"}, {"dnf", "dnf"}, {"pacman", "pacman"}} {
		if _, err := exec.LookPath(p[0]); err == nil {
			return p[1]
		}
	}
	return ""
}

// KernelFindings reports the guest kernels, in the Image builds group (the
// gpu kernel: Optional features). The cpu kernel is needed to build
// any image; the gpu kernel only for GPU images, so its absence is not a
// finding. A missing required kernel is an error: no new default image can be built.
// Existing images carry their own kernel and still run.
func KernelFindings(kernels []KernelInfo) []doctor.Result {
	var out []doctor.Result
	for _, k := range kernels {
		n := len(out)
		switch {
		case k.Error == "":
			level := doctor.OK
			label := "signed guest"
			if k.Label != "managed" {
				level = doctor.Warn
				label = "custom guest"
			}
			out = append(out, doctor.Result{Level: level, Msg: fmt.Sprintf("%s %s kernel %s", label, k.Kind, k.Version)})
		case k.Kind == "gpu" && k.Error == "not found":
		case k.Error == "not found":
			out = append(out, doctor.Result{Level: doctor.Bad, Msg: fmt.Sprintf("no signed guest %s kernel at %s: new default images cannot be built", k.Kind, k.Path),
				Hint: "Build one: scuro kernel build -install " + k.Kind})
		case k.Kind == "gpu":
			out = append(out, doctor.Result{Level: doctor.Bad, Msg: fmt.Sprintf("the guest gpu kernel at %s cannot be verified: %s", k.Path, k.Error),
				Hint: "Build and select a new one: scuro gpu setup"})
		default:
			out = append(out, doctor.Result{Level: doctor.Bad, Msg: fmt.Sprintf("the guest %s kernel at %s cannot be verified: %s", k.Kind, k.Path, k.Error),
				Hint: "Check that this host trusts the publisher of the kernel, then install the kernel release again"})
		}
		// New images need the cpu kernel; only GPU VMs need the gpu kernel.
		group := doctor.ImageBuilds
		if k.Kind == "gpu" {
			group = doctor.Optional
		}
		doctor.InGroup(group, out[n:])
	}
	return out
}

// Report the running setting independently of systemd's next restart.
// Only root can read the loaded packet filter.
func peerRuntimeFindings(env doctor.Env) []doctor.Result {
	var out []doctor.Result
	enabled, err := RuntimePeerSetting()
	switch {
	case err != nil:
		out = append(out, doctor.Result{Level: doctor.Warn, Msg: "Cannot read running peer state", Hint: "Check scuro.service and the installed daemon version"})
	case !enabled:
		out = append(out, doctor.Result{Level: doctor.Warn, Msg: "The running daemon has peering disabled", Hint: "Use sudo scuro peer enable with the VMs stopped"})
	default:
		out = append(out, doctor.Result{Level: doctor.OK, Msg: "Peering is enabled in the running daemon"})
	}
	if os.Geteuid() != 0 {
		out = append(out, doctor.Result{Level: doctor.OK, Msg: "Run sudo scuro doctor -peers to check live firewall entries"})
	} else if nft := TrustedTool("nft"); nft != "" {
		table := env.Run(nft, "-n", "list", "table", "inet", firewall.Table)
		if !strings.Contains(table, "table inet scuro {") || !strings.Contains(table, "@peers4 accept") || !strings.Contains(table, "@peers6 accept") {
			out = append(out, doctor.Result{Level: doctor.Warn, Msg: "Cannot confirm the firewall rules for peers", Hint: "Read the active rules: sudo nft list table inet scuro"})
		} else if enabled {
			for _, ep := range firewall.PeerEndpoints(FirewallPeersDir) {
				if !PeerElement(table, ep) {
					out = append(out, doctor.Result{Level: doctor.Warn, Msg: fmt.Sprintf("Missing live peer firewall entry for %s port %d", ep.Addr, ep.Port), Hint: "Check scuro-firewall-refresh.service"})
				}
			}
		}
	}
	return out
}

func PeerElement(table string, ep firewall.Endpoint) bool {
	set := "peers4"
	if !ep.Addr.Is4() {
		set = "peers6"
	}
	_, tail, ok := strings.Cut(table, "set "+set+" {")
	if !ok {
		return false
	}
	first, _, _ := strings.Cut(tail, "}")
	words := strings.Fields(strings.ReplaceAll(first, ",", " "))
	for i := 2; i < len(words); i++ {
		if words[i-2] == ep.Addr.String() && words[i-1] == "." && words[i] == fmt.Sprint(ep.Port) {
			return true
		}
	}
	return false
}
