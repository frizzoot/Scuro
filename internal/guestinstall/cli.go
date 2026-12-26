//go:build linux

package guestinstall

import (
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// UI lets each binary print results in its own style.
type UI struct {
	OK, Note, Warn func(w io.Writer, format string, a ...any)
	Err            func(w io.Writer, msg string, hints ...string)
}

// Usage is the help text for the install commands.
const Usage = `Usage: %[1]s install [-root DIR] [-agent FILE] [-init NAME] [-config FILE] [-dry-run]
       %[1]s remove  [-root DIR] [-dry-run]
       %[1]s status  [-root DIR]

Adds the Scuro guest agent to a Linux system that was not built by Scuro, so Scuro can
stop, monitor and connect it. It only adds files (under /opt/scuro and as a service);
the OS keeps its own kernel, init and packages. remove takes the same files out again.
-root is the guest's root file system: %[2]s
-init is systemd, openrc, runit or sysv; the default is what the system has.
-config is a file of scuro.* settings for a VM that the host does not start with them.
`

// CLI runs the install, remove and status commands. name is how the user
// invoked them ("scuro agent"); hostSide means -root is required and no default
// agent binary is guessed from the running program's own name.
func CLI(name string, hostSide bool, args []string, stdout, stderr io.Writer, ui UI) int {
	rootHelp := `the running system by default.`
	if hostSide {
		rootHelp = `a directory where the VM's disk is mounted (required).`
	}
	usage := fmt.Sprintf(Usage, name, rootHelp)
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	cmd := args[0]
	if cmd == "-h" || cmd == "--help" || cmd == "help" {
		fmt.Fprint(stdout, usage)
		return 0
	}
	fs := flag.NewFlagSet(name+" "+cmd, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	root := fs.String("root", "", "")
	agent := fs.String("agent", "", "")
	initName := fs.String("init", "", "")
	config := fs.String("config", "", "")
	dry := fs.Bool("dry-run", false, "")
	if err := fs.Parse(args[1:]); err != nil || fs.NArg() > 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	if *root == "" {
		if hostSide {
			ui.Err(stderr, "say which directory holds the VM's root file system with -root", "mount the disk first, then run: "+name+" "+cmd+" -root /mnt/vm")
			return 2
		}
		*root = "/"
	}
	switch cmd {
	case "install":
		return install(name, hostSide, *root, *agent, Init(*initName), *config, *dry, stdout, stderr, ui)
	case "remove":
		rep, err := Remove(*root, *dry)
		if err != nil {
			ui.Err(stderr, err.Error())
			return 1
		}
		if *dry {
			ui.OK(stdout, "would remove %d files", len(rep.Files))
		} else {
			ui.OK(stdout, "removed the Scuro agent (%d files)", len(rep.Files))
		}
		return 0
	case "status":
		rep, sum, err := Status(*root)
		if err != nil {
			ui.Err(stderr, err.Error())
			return 1
		}
		fmt.Fprintf(stdout, "System:  %s (%s, %s)\n", rep.Target.OS, orDash(rep.Target.Arch), rep.Target.Init)
		if sum == "" {
			fmt.Fprintln(stdout, "Agent:   not installed")
		} else {
			fmt.Fprintf(stdout, "Agent:   installed (sha256 %s)\n", sum[:16])
		}
		return 0
	}
	fmt.Fprint(stderr, usage)
	return 2
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func install(name string, hostSide bool, root, agent string, init Init, config string, dry bool, stdout, stderr io.Writer, ui UI) int {
	if agent == "" {
		exe, err := os.Executable()
		if err != nil {
			ui.Err(stderr, err.Error())
			return 1
		}
		agent = exe
		if hostSide {
			agent = filepath.Join(filepath.Dir(exe), "scuro-agent")
		}
	}
	switch init {
	case "", Systemd, OpenRC, Runit, SysV, NoInit:
	default:
		ui.Err(stderr, fmt.Sprintf("unknown init %q", init), "use systemd, openrc, runit, sysv or none")
		return 2
	}
	var conf string
	if config != "" {
		b, err := os.ReadFile(config)
		if err != nil {
			ui.Err(stderr, err.Error())
			return 1
		}
		conf = string(b)
	}
	rep, err := Install(Options{Root: root, Agent: agent, Init: init, Config: conf, DryRun: dry})
	if err != nil {
		ui.Err(stderr, err.Error())
		return 1
	}
	if rep.Target.OS != "" {
		ui.OK(stdout, "%s, started by %s", rep.Target.OS, rep.Target.Init)
	}
	verb := "added"
	if dry {
		verb = "would add"
	}
	ui.OK(stdout, "%s the Scuro agent (%d files)", verb, len(rep.Files))
	for _, f := range rep.Files {
		ui.Note(stdout, "%s", f)
	}
	for _, n := range rep.Notes {
		ui.Note(stdout, "%s", n)
	}
	for _, w := range rep.Warnings {
		ui.Warn(stdout, "%s", w)
	}
	if !dry && !live(root) {
		ui.Note(stdout, "the agent starts the next time this VM boots under Scuro. Undo with: %s remove -root %s", name, strings.TrimSpace(root))
	}
	return 0
}
