//go:build linux

// Command scuro-agent is PID 1 inside every Scuro guest. It is built
// statically (CGO_ENABLED=0) and installed at /usr/lib/scuro/agent in the
// image; the kernel command line starts it with init=.
package main

import (
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"time"

	"scuro/internal/agent"
	"scuro/internal/buildinfo"
	"scuro/internal/chansec"
	"scuro/internal/proto"
	"scuro/internal/tpm"
	"scuro/internal/vsock"
	"scuro/internal/workload"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "version" {
		if err := buildinfo.VersionCommand(os.Stdout, "scuro-agent", os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		return
	}
	if len(os.Args) > 1 {
		os.Exit(subcommand(os.Args[1:]))
	}
	if os.Getpid() != 1 {
		agent.Logf("must run as PID 1")
		os.Exit(1)
	}
	go agent.Reap()

	if err := run(); errors.Is(err, agent.ErrVaultMaintenance) {
		agent.Logf("%v", err)
	} else if err != nil {
		agent.Logf("fatal: %v", err)
	}
	agent.WipeAfterWorkload()
	agent.PowerOff()
}

func run() error {
	if err := agent.MountBase(); err != nil {
		return err
	}
	agent.Logf("booted; mounts ready")
	// Before any program of the image starts.
	if err := agent.SetupTranslation(); err != nil {
		return err
	}
	go agent.KeepClock(agent.ClockInterval)
	cmdline, err := os.ReadFile("/proc/cmdline")
	if err != nil {
		return err
	}
	agent.SetVRAMWipe(agent.ParseVRAMWipe(string(cmdline)))
	w, err := workload.Load(workload.Path)
	if err != nil {
		return err
	}
	if err := agent.LoopbackUp(); err != nil {
		return err
	}
	// The policy's GPU driver volume, before any module loads: its modules
	// come first, and the firmware loader must already look there.
	driver, err := agent.MountDriver(string(cmdline))
	if err != nil {
		return err
	}
	modules := w.Modules
	if driver != nil {
		modules = append(driver.ModulePaths(), modules...)
	}
	if err := agent.LoadModules(modules, w.ModuleParams); err != nil {
		return err
	}
	if err := agent.DisableModules(); err != nil {
		return err
	}
	gpuNodes := w.NvidiaNodes || driver != nil
	if gpuNodes {
		if err := agent.NvidiaNodes(); err != nil {
			return err
		}
	}
	// With the image's own C library, and before anything of a machine's own
	// system runs: whoever owns that system could have changed it to read
	// what an earlier VM left on the card.
	if gpuNodes {
		if err := agent.WipeBeforeWorkload(); err != nil {
			return err
		}
	}
	if err := agent.MountScratch(w.UID, w.GID); err != nil {
		return err
	}
	if err := agent.MountWritablePaths(w); err != nil {
		return err
	}
	if err := agent.MountVolumes(); err != nil {
		return err
	}

	meas, err := setupTPM(string(cmdline))
	if err != nil {
		return err
	}
	if w.MachineRoot() && !agent.VaultAttached() {
		return errors.New("this image keeps its system in the vault, but this VM has none. Give it one in its policy (resources.vault_mib)")
	}
	commitVault, err := agent.MountVault(meas, string(cmdline), w.UID, w.GID)
	if err != nil {
		return err
	}
	ch, err := setupChannel(string(cmdline), meas)
	if err != nil {
		return err
	}
	if err := meas.MeasureBoot(string(cmdline)); err != nil {
		return err
	}
	peer, err := setupEndToEnd(string(cmdline))
	if err != nil {
		return err
	}
	dial := agent.DialRouter
	if ch != nil {
		dial = ch.DialSecure(agent.DialRouter)
	}
	setupInspectCA(dial)
	agent.SetHostName(peer)
	if err := agent.CheckMachineSwaps(w, agent.VMSwaps); err != nil {
		return err
	}
	router := agent.RouterUpstream(dial, peer)
	up := agent.SwapUpstream(router, agent.VMSwaps)
	for _, s := range []struct {
		addr  string
		serve func(net.Listener, agent.Upstream) error
	}{{agent.HTTPProxyAddr, agent.ServeHTTPConnect}, {agent.SOCKSProxyAddr, agent.ServeSOCKS5}} {
		l, err := net.Listen("tcp", s.addr)
		if err != nil {
			return err
		}
		go s.serve(l, up)
	}
	for _, p := range w.VMPorts {
		l, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(p.Local)))
		if err != nil {
			return err
		}
		go agent.ServeVMPort(l, agent.SwapPortUpstream(router, agent.VMSwaps, p.Local), p)
	}
	taken := map[int]bool{}
	for _, p := range w.VMPorts {
		taken[p.Local] = true
	}
	for _, p := range agent.PolicyPorts {
		if taken[p.Local] {
			agent.Logf("policy local port %d ignored: the image already opens it", p.Local)
			continue
		}
		l, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(p.Local)))
		if err != nil {
			return err
		}
		go agent.ServeVMPort(l, agent.SwapPortUpstream(router, agent.VMSwaps, p.Local), p)
	}
	inbound, err := vsock.Listen(vsock.CIDAny, proto.ServicePort)
	if err != nil {
		return err
	}
	go agent.ServeInbound(inbound, func(c net.Conn) uint32 {
		if vc, ok := c.(*vsock.Conn); ok {
			return vc.PeerCID()
		}
		return 0
	}, ch, peer, meas)

	if w.MachineRoot() {
		// The first start downloads the system through the proxies above,
		// so this comes after them, and before anything of the system runs.
		if err := agent.InstallSystem(agent.VaultMount, up); err != nil {
			return err
		}
		if err := agent.SwitchRoot(agent.VaultMount); err != nil {
			return err
		}
		if err := agent.MachineTrust(); err != nil {
			return err
		}
	}

	// Last measurement before untrusted code runs: anything extended after
	// this in the log came from the workload's time. The programs of a
	// machine's own system count as such, and LinkDriver runs one of them.
	if err := meas.Measure(tpm.EventStart, w.Argv[0]); err != nil {
		return err
	}
	if meas != nil {
		agent.Logf("boot measured into the TPM (PCR %d)", tpm.PCR)
	}
	if w.MachineRoot() && driver != nil {
		if err := agent.LinkDriver(); err != nil {
			return err
		}
	}
	agent.Logf("starting workload %s", w.Argv[0])
	done, err := agent.StartWorkload(w)
	if err != nil {
		return err
	}
	if commitVault != nil {
		if err := commitVault(); err != nil {
			return err
		}
	}
	if w.MachineRoot() {
		agent.WatchMachinePower(func() error { return agent.RequestRestart(dial) })
	}
	st := <-done
	switch {
	case st.Exited():
		agent.Logf("workload exited with status %d", st.ExitStatus())
	case st.Signaled():
		agent.Logf("workload killed by signal %v", st.Signal())
	default:
		agent.Logf("workload ended: %v", st)
	}
	return nil
}

// setupChannel makes this boot's key and enrolls it with the router, before
// the workload exists, when the host asked for a secure channel. It returns
// nil when the host did not (the VM's policy or the daemon opted out).
func setupChannel(cmdline string, meas *agent.Measurer) (*agent.Channel, error) {
	key, err := agent.ParseTrust(cmdline)
	if err != nil {
		return nil, err
	}
	if key == nil {
		agent.Logf("WARNING: secure channel is OFF for this VM; links to the router are not authenticated")
		return nil, nil
	}
	ch, err := agent.NewChannel(key)
	if err != nil {
		return nil, err
	}
	if meas != nil {
		ch.AK = meas.AKPub
	}
	if err := ch.Enroll(agent.DialControl, 20*time.Second); err != nil {
		return nil, err
	}
	agent.Logf("secure channel ready")
	return ch, nil
}

// setupInspectCA installs the router's per-VM inspection CA into the trust
// bundle the workload is started with, so read_only egress rules can work. A
// router without inspection just means those rules fail closed.
func setupInspectCA(dial func() (net.Conn, error)) {
	pem, env, swaps, err := agent.FetchInspectCA(dial)
	if err == nil {
		err = agent.InstallInspectCA(pem, agent.TrustDir, agent.SystemBundle)
	}
	if err != nil {
		agent.Logf("read-only egress and credential swap are unavailable: %v", err)
		return
	}
	agent.SecretEnv = env
	if agent.VMSwaps, err = agent.LoadSwaps(swaps); err != nil {
		agent.Logf("credential swap is unavailable: %v", err)
		return
	}
	agent.Logf("read-only egress ready (inspection CA installed)")
	if len(env) > 0 {
		agent.Logf("credentials ready (%d in the workload's environment, %d swapped by this agent for VM-to-VM requests)", len(env), len(swaps))
	}
}

// setupEndToEnd loads this VM's end-to-end identity when the host asked for
// one (scuro.e2e=on). Then a missing or bad peer disk is fatal: the workload
// must not start with VM-to-VM streams the router could read.
func setupEndToEnd(cmdline string) (*chansec.Peer, error) {
	if !agent.ParseEndToEnd(cmdline) {
		agent.Logf("WARNING: end-to-end encryption is OFF for this VM; the host router can read its VM-to-VM streams")
		return nil, nil
	}
	disk, err := agent.FindBySerial(agent.PeerSerial)
	if err != nil {
		return nil, fmt.Errorf("end-to-end identity: no peer disk: %w", err)
	}
	peer, err := agent.LoadPeer(disk)
	if err != nil {
		return nil, err
	}
	agent.Logf("end-to-end encryption ready (identity %s)", peer.Name)
	return peer, nil
}

// setupTPM opens the virtual TPM when the host attached one. A TPM that
// fails is fatal only when the host said it is required; otherwise the VM
// runs unmeasured and says so.
func setupTPM(cmdline string) (*agent.Measurer, error) {
	mode := agent.ParseTPMMode(cmdline)
	if mode == agent.TPMOff {
		return nil, nil
	}
	m, err := agent.OpenTPM()
	if err != nil {
		if mode == agent.TPMRequired {
			return nil, err
		}
		agent.Logf("WARNING: measured boot is OFF: %v", err)
		return nil, nil
	}
	return m, nil
}
