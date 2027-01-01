package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"scuro/internal/app"
	"scuro/internal/helperipc"
	"scuro/internal/imagebuild"
	"scuro/internal/limits"
	"scuro/internal/strictjson"
	"scuro/internal/term"
)

func limitsCmd(args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 {
		switch args[0] {
		case "show":
			return limitsShow(args[1:], stdout, stderr)
		case "set", "clear":
			return limitsChange(args[0], args[1:], limits.Path, stdout, stderr)
		}
	}
	fmt.Fprint(stderr, usageOf("limits"))
	return 2
}

func limitsShow(args []string, stdout, stderr io.Writer) int {
	args, asJSON := jsonFlag(args)
	if len(args) != 0 {
		fmt.Fprint(stderr, usageOf("limits show"))
		return 2
	}
	req := helperipc.Request{Op: helperipc.OpLimits}
	resp, err := app.DaemonCall(req)
	switch {
	case err != nil:
		app.DaemonUnreachable(stderr, err)
		return 1
	case helperipc.IsOldDaemon(req.Op, resp.Error):
		term.UIErr(stderr, "The running Scuro service is older than this command and has no limits",
			"Stop the VMs, then restart the services: "+restartServices)
		return 1
	case resp.Error != "":
		hint := ""
		if strictjson.SaysNewer(resp.Error) {
			hint = "Update Scuro to use it. No VM can start until then"
		} else if strings.Contains(resp.Error, "cannot read the limits") {
			hint = "Replace the file: scuro limits set -vcpus N -memory-mib N. Or remove the limits: scuro limits clear"
		}
		term.UIErr(stderr, resp.Error, hint)
		return 1
	case resp.Limits == nil:
		term.UIErr(stderr, "The daemon sent no limits")
		return 1
	}
	l := resp.Limits
	if asJSON {
		return writeJSONObject(stdout, stderr, map[string]any{
			"vcpu_limit": l.VCPULimit, "memory_mib_limit": l.MemoryMiBLimit,
			"vcpus_allocated": l.VCPUsAllocated, "memory_mib_allocated": l.MemoryMiBAllocated, "vms": l.VMs,
		})
	}
	of := func(used, limit string, limited bool) string {
		if !limited {
			return used + ", no limit"
		}
		return used + " of " + limit
	}
	term.UIRows(stdout,
		[2]string{"vCPUs", of(fmt.Sprint(l.VCPUsAllocated), fmt.Sprint(l.VCPULimit), l.VCPULimit > 0)},
		[2]string{"Guest memory", of(limits.Memory(l.MemoryMiBAllocated), limits.Memory(l.MemoryMiBLimit), l.MemoryMiBLimit > 0)},
		[2]string{"VMs", fmt.Sprintf("%d running or paused", l.VMs)})
	return 0
}

// limitsChange writes or removes the file. The helper reads it at each start,
// so no service restarts and no VM stops.
func limitsChange(verb string, args []string, path string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("limits "+verb, flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprint(stderr, usageOf("limits "+verb))
		WriteFlags(stderr, fs)
	}
	var want limits.Limits
	if verb == "set" {
		fs.IntVar(&want.VCPUs, "vcpus", 0, "most vCPUs for all running and paused VMs together. 0 removes this limit")
		fs.IntVar(&want.MemoryMiB, "memory-mib", 0, "most guest memory for all running and paused VMs together, in MiB. 0 removes this limit")
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}
	vcpus, memory := flagGiven(fs, "vcpus"), flagGiven(fs, "memory-mib")
	if fs.NArg() != 0 || (verb == "set" && !vcpus && !memory) {
		fs.Usage()
		return 2
	}
	if err := want.Check(); err != nil {
		term.UIErr(stderr, term.ErrText(err))
		return 2
	}
	if path == limits.Path && os.Geteuid() != 0 {
		scuro := app.TrustedTool("scuro")
		if scuro == "" {
			term.UIErr(stderr, "Install Scuro before setting the limits of this host")
			return 1
		}
		argv := append([]string{scuro, "limits", verb}, args...)
		if err := (imagebuild.ExecRunner{Out: stdout, Err: stderr}).Run(imagebuild.Cmd{Argv: argv, Sudo: true}); err != nil {
			return 1
		}
		return 0
	}
	// One change at a time, from reading the old values to the new file.
	lock, err := lockFile(filepath.Join(filepath.Dir(path), ".limits.lock"))
	if err != nil {
		term.UIErr(stderr, "Cannot lock the limits: "+term.ErrText(err))
		return 1
	}
	defer lock.Close()
	if verb == "clear" {
		err := os.Remove(path)
		if err == nil {
			err = syncDir(filepath.Dir(path))
		}
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			term.UIErr(stderr, term.ErrText(err))
			return 1
		}
		term.UIOK(stdout, "This host has no limits")
		return 0
	}
	if !vcpus || !memory {
		// The value that was not given stays.
		now, err := limits.Load(path, path == limits.Path)
		if err != nil {
			term.UIErr(stderr, "Cannot read the limits that are set now: "+term.ErrText(err), "Give both values to replace the file")
			return 1
		}
		if !vcpus {
			want.VCPUs = now.VCPUs
		}
		if !memory {
			want.MemoryMiB = now.MemoryMiB
		}
	}
	if err := writeLimits(path, want); err != nil {
		term.UIErr(stderr, term.ErrText(err))
		return 1
	}
	term.UIOK(stdout, "Set the limits for all VMs together")
	show := func(s string, limited bool) string {
		if !limited {
			return "no limit"
		}
		return s
	}
	term.UIRows(stdout,
		[2]string{"vCPUs", show(fmt.Sprint(want.VCPUs), want.VCPUs > 0)},
		[2]string{"Guest memory", show(limits.Memory(want.MemoryMiB), want.MemoryMiB > 0)})
	term.UINote(stdout, "VMs that run now keep running. The limits apply to the next start")
	return 0
}

func writeLimits(path string, l limits.Limits) error {
	tmp, err := stageFirewallFile(path, l.JSON())
	if err != nil {
		return err
	}
	defer os.Remove(tmp)
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	return syncDir(filepath.Dir(path))
}
