//go:build linux

package main

import (
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"scuro/internal/agent"
	"scuro/internal/guestinstall"
	"scuro/internal/proto"
	"scuro/internal/vsock"
)

var plainUI = guestinstall.UI{
	OK:   func(w io.Writer, f string, a ...any) { fmt.Fprintf(w, "OK: "+f+"\n", a...) },
	Note: func(w io.Writer, f string, a ...any) { fmt.Fprintf(w, "    "+f+"\n", a...) },
	Warn: func(w io.Writer, f string, a ...any) { fmt.Fprintf(w, "Warning: "+f+"\n", a...) },
	Err: func(w io.Writer, msg string, hints ...string) {
		fmt.Fprintf(w, "Error: %s\n", msg)
		for _, h := range hints {
			fmt.Fprintf(w, "  Hint: %s\n", h)
		}
	},
}

const usage = `Usage: scuro-agent                 (as PID 1 in a Scuro image)
       scuro-agent run [-wait]     (as a service in an imported VM)
       scuro-agent install | remove | status   (see: scuro-agent help)
`

func subcommand(args []string) int {
	switch args[0] {
	case "install", "remove", "status":
		return guestinstall.CLI("scuro-agent", false, args, os.Stdout, os.Stderr, plainUI)
	case "run":
		return runCompanion(args[1:])
	case "__file":
		return agent.FileCommand(args[1:], os.Stdin, os.Stdout, os.Stderr)
	case "help", "-h", "--help":
		fmt.Print(usage)
		fmt.Println()
		fmt.Printf(guestinstall.Usage, "scuro-agent", "the running system by default.")
		return 0
	}
	fmt.Fprint(os.Stderr, usage)
	return 2
}

// runCompanion is the agent as an ordinary service inside a VM that keeps its
// own kernel and init (an imported VM). It does the parts of the PID 1 agent
// that do not need to own the machine: the secure channel, the proxies to the
// router (the VM has no network card, so this is how it reaches anything),
// inbound connections from the host and other VMs, health, and clean stop. It
// does not mount, load modules, wipe memory or run a workload: the OS does all of
// that itself.
func runCompanion(args []string) int {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	wait := fs.Bool("wait", false, "")
	if err := fs.Parse(args); err != nil || fs.NArg() > 0 {
		fmt.Fprint(os.Stderr, usage)
		return 2
	}
	settings, src := agent.HostConfig(agent.FwCfgPath, agent.ConfPath, agent.CmdlinePath)
	if settings == "" {
		agent.Logf("this VM was not started with Scuro settings (looked in %s, %s, %s); nothing to do",
			agent.FwCfgPath, agent.ConfPath, agent.CmdlinePath)
		if *wait {
			// Under a supervisor that restarts on exit, stay quiet instead.
			c := make(chan os.Signal, 1)
			signal.Notify(c, syscall.SIGTERM, syscall.SIGINT)
			<-c
		}
		return 0
	}
	agent.Logf("settings from %s", src)
	if err := companion(settings); err != nil {
		agent.Logf("fatal: %v", err)
		return 1
	}
	return 0
}

func companion(settings string) error {
	agent.OnShutdown = guestPowerOff
	ch, err := setupChannel(settings, nil)
	if err != nil {
		return err
	}
	if agent.ParseTPMMode(settings) != agent.TPMOff {
		agent.Logf("measured boot is not available for an imported VM; the vTPM is left to the OS")
	}
	peer, err := setupEndToEnd(settings)
	if err != nil {
		return err
	}
	dial := agent.DialRouter
	if ch != nil {
		dial = ch.DialSecure(agent.DialRouter)
	}
	up := agent.RouterUpstream(dial, peer)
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
	inbound, err := vsock.Listen(vsock.CIDAny, proto.ServicePort)
	if err != nil {
		return err
	}
	go agent.ServeInbound(inbound, func(c net.Conn) uint32 {
		if vc, ok := c.(*vsock.Conn); ok {
			return vc.PeerCID()
		}
		return 0
	}, ch, peer, nil)
	agent.Logf("ready; proxies on %s and %s", agent.HTTPProxyAddr, agent.SOCKSProxyAddr)
	c := make(chan os.Signal, 1)
	signal.Notify(c, syscall.SIGTERM, syscall.SIGINT)
	<-c
	return nil
}

// guestPowerOff asks the guest's own init to power off, so its services stop
// cleanly. If that does not work in a minute, it syncs and powers off anyway:
// the host asked for this VM to stop.
func guestPowerOff() {
	agent.Logf("clean stop requested by the host: asking the OS to power off")
	for _, c := range [][]string{
		{"/usr/bin/systemctl", "poweroff"}, {"/bin/systemctl", "poweroff"},
		{"/sbin/poweroff"}, {"/usr/sbin/poweroff"}, {"/bin/busybox", "poweroff"},
	} {
		if _, err := os.Stat(c[0]); err != nil {
			continue
		}
		if err := exec.Command(c[0], c[1:]...).Run(); err == nil {
			break
		} else {
			agent.Logf("%s: %v", strings.Join(c, " "), err)
		}
	}
	time.Sleep(60 * time.Second)
	agent.Logf("the OS did not power off; powering off now")
	syscall.Sync()
	syscall.Reboot(syscall.LINUX_REBOOT_CMD_POWER_OFF)
}
