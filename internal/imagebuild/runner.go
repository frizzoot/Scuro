package imagebuild

import (
	"io"
	"os"
	"os/exec"
)

// Cmd is one external program to run.
type Cmd struct {
	Argv   []string
	Dir    string
	Sudo   bool      // run through sudo
	Stdin  io.Reader // nil for none
	Stdout io.Writer // nil to show the program's output
	Stderr io.Writer // optional capture, including capability probes
	Quiet  bool      // hide stdout and stderr (for yes/no probes)
}

// Runner runs external programs. Tests replace it.
type Runner interface {
	Run(c Cmd) error
}

// ExecRunner runs programs for real, writing their output to Out and Err.
type ExecRunner struct {
	Out, Err io.Writer
}

// Run implements Runner.
func (r ExecRunner) Run(c Cmd) error {
	argv := c.Argv
	if c.Sudo {
		argv = append([]string{"sudo"}, argv...)
	}
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Dir = c.Dir
	cmd.Stdin = c.Stdin
	switch {
	case c.Quiet:
	case c.Stdout != nil:
		cmd.Stdout = c.Stdout
		cmd.Stderr = r.errOrStderr()
	default:
		cmd.Stdout = r.outOrStdout()
		cmd.Stderr = r.errOrStderr()
	}
	if c.Quiet && c.Stdout != nil {
		cmd.Stdout = c.Stdout
	}
	if c.Stderr != nil {
		cmd.Stderr = c.Stderr
	}
	return cmd.Run()
}

func (r ExecRunner) outOrStdout() io.Writer {
	if r.Out != nil {
		return r.Out
	}
	return os.Stdout
}

func (r ExecRunner) errOrStderr() io.Writer {
	if r.Err != nil {
		return r.Err
	}
	return os.Stderr
}
