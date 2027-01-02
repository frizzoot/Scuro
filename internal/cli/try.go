package cli

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"scuro/internal/app"
	"scuro/internal/atomicdir"
	"scuro/internal/helperipc"
	"scuro/internal/policy"
	"scuro/internal/proto"
	"scuro/internal/term"
)

var tryUsage = SynopsisOf("try")

// tryWaitLimit is how long a trial VM has to take commands by default. The
// first start of a Debian machine installs its system, which takes minutes.
const tryWaitLimit = 15 * time.Minute

// tryOutput is one file or directory copied out of a trial VM.
type tryOutput struct {
	Path string `json:"path"` // in the VM
	File string `json:"file"` // on the host
}

// tryMissing is a -out copy that did not reach its place. Staged is set when
// the files arrived but could not be moved into place: they stay there.
type tryMissing struct {
	Path   string `json:"path"`
	File   string `json:"file"`
	Error  string `json:"error"`
	Staged string `json:"staged,omitempty"`
	// reported: the copy step printed its own error already.
	reported bool
}

// tryCleanup is what the removal of a trial VM confirmed. VM is "removed",
// "stopped" (its definition stays), "running" or "unknown". Vault is
// "removed", "kept", "unknown", or "none" for a VM without a vault.
type tryCleanup struct {
	VM, Vault string
	Err       error
}

// tryJob is one trial: a new VM made from a policy, one command or SSH
// session in it, the copies in and out, and the removal of the VM.
type tryJob struct {
	name, instance, vaultID string
	task                    string // what Ctrl-C cancels
	// agent: commands and copies go through the guest agent, bound to this
	// instance. Otherwise they go through ssh, as child processes, because
	// `scuro ssh` and `scuro cp -transport ssh` hand the process to ssh.
	agent bool
	log   io.Writer // Scuro's own lines
	ctx   context.Context
}

// selfRun runs this scuro binary as a child with args and returns its exit
// status. A child that ctx ends returns 124 when ctx timed out.
var selfRun = func(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) (int, error) {
	self, err := osExecutable()
	if err != nil {
		return 1, err
	}
	cmd := exec.CommandContext(ctx, self, args...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = stdin, stdout, stderr
	err = cmd.Run()
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return 124, nil
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		if status, ok := exit.Sys().(syscall.WaitStatus); ok && status.Signaled() {
			return 128 + int(status.Signal()), nil
		}
		return exit.ExitCode(), nil
	}
	if err != nil {
		return 1, err
	}
	return 0, nil
}

// sshClientInstalled reports whether the OpenSSH client is on PATH. Tests
// replace it.
var sshClientInstalled = func() bool {
	_, err := exec.LookPath("ssh")
	return err == nil
}

// tryInterrupts delivers Ctrl-C and SIGTERM to a trial; tests replace it.
var tryInterrupts = func() (<-chan os.Signal, func()) {
	c := make(chan os.Signal, 1)
	signal.Notify(c, syscall.SIGINT, syscall.SIGTERM)
	return c, func() { signal.Stop(c) }
}

// tryName is a new VM name from the policy's name: NAME-try-XXXXXX.
func tryName(base string) string {
	var b [3]byte
	rand.Read(b[:])
	suffix := "-try-" + hex.EncodeToString(b[:])
	base = strings.TrimRight(base[:min(len(base), 63-len(suffix))], "-")
	return base + suffix
}

// gate passes writes on until it is closed, so a wait that is given up does
// not print over what follows.
type gate struct {
	mu     sync.Mutex
	w      io.Writer
	closed bool
}

func (g *gate) Write(p []byte) (int, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return len(p), nil
	}
	return g.w.Write(p)
}

func (g *gate) close() {
	g.mu.Lock()
	g.closed = true
	g.mu.Unlock()
}

// tryCmd starts a new VM from a policy, copies files in, runs one command or
// an SSH session, copies files out and removes the VM with its vault.
func tryCmd(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("try", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, tryUsage+notesOf("try")); WriteFlags(stderr, fs) }
	image := fs.String("image", "", "installed image (default: the policy's image.name, or the image named like the policy)")
	var ins, outs stringList
	fs.Var(&ins, "in", "copy this file or directory into the VM before the command (repeat)")
	fs.Var(&outs, "out", "copy this path out of the VM after the command, relative to the home directory (repeat)")
	to := fs.String("to", ".", "host directory for the -out copies")
	keep := fs.Bool("keep", false, "keep the VM running after the command")
	secs := fs.Int("t", 0, "limit command time in seconds (0 for no limit). Over SSH the connection ends and the command may continue")
	wait := fs.Int("wait", int(tryWaitLimit/time.Second), "allow this many seconds for the guest agent or SSH to become ready")
	asJSON := fs.Bool("json", false, "write the result and the command's output as JSON")
	head, command := args, []string(nil)
	if i := slices.Index(args, "--"); i >= 0 {
		head, command = args[:i], args[i+1:]
		if len(command) == 0 {
			fmt.Fprint(stderr, tryUsage)
			return 2
		}
	}
	operands, err := parseAnywhere(fs, head)
	if err != nil {
		return 2
	}
	switch {
	case len(operands) == 0, command != nil && len(operands) != 1:
		fmt.Fprint(stderr, tryUsage)
		return 2
	case command == nil:
		command = operands[1:]
	}
	if *secs < 0 || *wait < 1 || *wait > 86400 || *asJSON && len(command) == 0 || len(command) == 0 && *secs != 0 {
		fmt.Fprint(stderr, tryUsage)
		return 2
	}
	outputs, err := tryOutputs(outs, *to)
	if err != nil {
		term.UIErr(stderr, term.ErrText(err))
		return 1
	}
	for _, in := range ins {
		if _, err := os.Stat(in); err != nil {
			term.UIErr(stderr, term.ErrText(err))
			return 1
		}
	}
	t, err := loadTemplate(operands[0], *image)
	if err != nil {
		hint := ""
		if errors.Is(err, errNeedImage) {
			hint = "Add -image IMAGE"
		}
		term.UIErr(stderr, term.ErrText(err), hint)
		return 1
	}
	name := tryName(t.p.Name)
	text, p, err := t.renamed(name)
	if err != nil {
		term.UIErr(stderr, term.ErrText(err))
		return 1
	}
	// An imported disk image keeps a persistent copy of its disk between
	// runs unless its policy asks for a fresh copy. A trial asks for one, so
	// the copy goes when the VM stops and nothing stays under the random
	// name. When the image list cannot be read, it asks too: the field is
	// harmless for a Scuro image.
	imgInfo, bootKnown := lookupImage(t.image)
	imported := bootKnown && imgInfo.Boot == "disk"
	if (imported || !bootKnown) && p.Boot.Kernel == "" && p.Boot.Disk != policy.DiskEphemeral {
		if text, err = policy.SetBootDisk(text, policy.DiskEphemeral); err == nil {
			p, err = policy.Parse(text)
		}
		if err != nil {
			term.UIErr(stderr, term.ErrText(err))
			return 1
		}
	}
	agent, ssh := p.Network.HostExec, hostLogin(p)
	switch {
	case len(command) == 0 && !ssh:
		term.UIErr(stderr, "Cannot open a session in a VM from "+t.path+". Its policy allows no SSH from this host", "Give a command after --")
		return 1
	case !agent && !ssh:
		term.UIErr(stderr, "Cannot run commands in a VM from "+t.path+". Its policy allows no host_exec and no SSH from this host",
			`Add "host_exec": true to the network object of a copy of the policy. Keep its other fields`)
		return 1
	}
	if (len(command) == 0 || !agent) && !sshClientInstalled() {
		term.UIErr(stderr, "ssh is not installed. The trial runs its command over SSH", "Install the OpenSSH client package")
		return 1
	}
	keys := app.LoginKeys()
	if len(keys) == 0 && ssh && bootKnown && imgInfo.NeedsLogin {
		term.UIErr(stderr, "The "+t.image+" image takes an SSH key for login, and there is none in ~/.ssh",
			"Make one, then run the same command again: ssh-keygen -t ed25519")
		return 1
	}
	if bootKnown {
		warnMissingSourcesFor(stderr, imgInfo, p)
	}

	interrupts, stopSignals := tryInterrupts()
	defer stopSignals()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	interrupted := false
	var mu sync.Mutex
	go func() {
		select {
		case <-interrupts:
			mu.Lock()
			interrupted = true
			mu.Unlock()
			cancel()
			// The removal runs next. A second Ctrl-C ends scuro at once.
			stopSignals()
		case <-ctx.Done():
		}
	}()
	wasInterrupted := func() bool { mu.Lock(); defer mu.Unlock(); return interrupted }

	uiProgress(stderr, "Starting %s from %s with the image %s", name, t.path, t.image)
	req := ChangeRun("", string(text), t.image, keys).Req
	req.Forget = true
	resp, ok := lifecycleCall(req, stderr)
	if !ok {
		return 1
	}
	if len(resp.VMs) != 1 || resp.VMs[0].Name != name || resp.VMs[0].Instance == "" {
		term.UIErr(stderr, "Cannot confirm which VM was started. Check it with scuro ps before you remove anything")
		return 1
	}
	j := &tryJob{name: name, instance: resp.VMs[0].Instance, vaultID: resp.VMs[0].VaultID, task: "trial", agent: agent, log: stderr, ctx: ctx}
	result := map[string]any{"action": "try", "name": name, "policy_file": t.path, "image": t.image, "instance": j.instance}

	var failure error // a Scuro step before or during the command
	ran, code, timedOut := false, 0, false
	var so, se *capped
	copied, missing := []tryOutput{}, []tryMissing{}
	session := len(command) == 0 || !agent
	if err := j.ready(time.Duration(*wait)*time.Second, agent, session, *keep); err != nil {
		failure = err
	}
	if failure == nil && len(ins) != 0 && !wasInterrupted() {
		uiProgress(stderr, "Copying %d %s into %s", len(ins), term.Plural(len(ins), "item", "items"), name)
		failure = j.copyIn(ins)
	}
	if failure == nil && !wasInterrupted() {
		out, errw := stdout, stderr
		if *asJSON {
			so, se = &capped{max: execMaxCapture}, &capped{max: execMaxCapture}
			out, errw = so, se
		}
		timeout := time.Duration(*secs) * time.Second
		if len(command) == 0 {
			code, failure = j.session(stdin, stdout, stderr)
		} else if agent {
			code, timedOut, failure = j.execAgent(command, stdin, out, errw, timeout)
		} else {
			code, timedOut, failure = j.execSSH(command, stdin, out, errw, timeout)
		}
		ran = failure == nil && !wasInterrupted()
	}
	if ran {
		// Every -out path is tried, also after the command failed: a log
		// can explain the failure.
		for _, o := range outputs {
			if wasInterrupted() {
				break
			}
			uiProgress(stderr, "Copying %s out of %s", o.Path, name)
			if m := j.copyOut(o); m != nil {
				if !m.reported {
					term.UIWarn(stderr, "%s", capitalize(m.Error))
				}
				missing = append(missing, *m)
				continue
			}
			copied = append(copied, o)
		}
	}
	// A -out path that did not arrive may still be in the VM, so the VM
	// stays for a copy by hand.
	keepVM := *keep || len(missing) != 0 && !wasInterrupted()
	clean := tryCleanup{VM: "running", Vault: "kept"}
	if j.vaultID == "" {
		clean.Vault = "none"
		if p.Resources.VaultMiB > 0 {
			clean.Vault = "unknown"
		}
	}
	if !keepVM {
		cancel() // ends any wait or child that is still running
		clean = j.remove()
		if clean.Err == nil && clean.Vault == "unknown" {
			clean.Err = fmt.Errorf("the vault of %s may stay. The start did not report its ID", name)
		}
	}
	// The disk of an imported image is a fresh copy that the helper deletes
	// when the VM stops. Its absence in a lookup of this disk is the evidence: a
	// deletion that failed leaves the disk in place. An image whose kind is
	// not known is checked the same way.
	disk := "none"
	if imported || !bootKnown {
		disk = j.diskState(imported, clean.VM)
		if disk == "kept" && clean.VM != "running" && clean.Err == nil {
			clean.Err = fmt.Errorf("the disk copy of %s was not deleted", name)
		}
		if disk == "unknown" && clean.Err == nil && !keepVM {
			clean.Err = fmt.Errorf("cannot confirm that the disk copy of %s was deleted", name)
		}
	}
	removed := clean.VM == "removed" && (clean.Vault == "removed" || clean.Vault == "none") && (disk == "removed" || disk == "none")
	var unconfirmed errUnconfirmed
	isUnconfirmed := errors.As(failure, &unconfirmed)

	status := code
	if timedOut {
		status = 124
	}
	stepsFailed := failure != nil || len(missing) != 0 || clean.Err != nil
	// The exit status is the command's when it failed. Otherwise it is 1
	// when a Scuro step failed, so a script never reads 0 for a job whose
	// results or cleanup are not confirmed.
	rc := status
	switch {
	case wasInterrupted():
		rc = 130
		failure = errors.New("interrupted")
		stepsFailed = true
	case !ran && timedOut:
		rc = 124 // the time limit ended an unconfirmed command
	case !ran:
		rc = 1
	case status == 0 && stepsFailed:
		rc = 1
	}
	if *asJSON {
		var exitCode any
		if ran {
			exitCode = status
		}
		result["ran"], result["exit_code"], result["timed_out"], result["interrupted"] = ran, exitCode, timedOut, wasInterrupted()
		if so != nil {
			result["stdout"], result["stderr"], result["truncated"] = so.String(), se.String(), so.cut || se.cut
		}
		result["outputs"], result["missing_outputs"] = copied, missing
		result["unconfirmed"] = isUnconfirmed
		result["vm"], result["vault"], result["disk"], result["removed"] = clean.VM, clean.Vault, disk, removed
		var errs []error
		if failure != nil {
			errs = append(errs, failure)
		}
		for _, m := range missing {
			errs = append(errs, errors.New(m.Error))
		}
		if clean.Err != nil {
			errs = append(errs, clean.Err)
		}
		if err := errors.Join(errs...); err != nil {
			result["error"] = term.WithoutComponent(err.Error())
		}
		if writeJSONObject(stdout, stderr, result) != 0 || stepsFailed {
			return 1
		}
		return 0
	}
	rows := [][2]string{}
	if ran && len(command) != 0 {
		rows = append(rows, [2]string{"Status", strconv.Itoa(status)})
	}
	for i, o := range copied {
		rows = append(rows, [2]string{map[bool]string{true: "Copied"}[i == 0], o.File})
	}
	for i, m := range missing {
		v := m.Path
		if m.Staged != "" {
			v += " (in " + m.Staged + ")"
		}
		rows = append(rows, [2]string{map[bool]string{true: "Not Copied"}[i == 0], v})
	}
	rows = append(rows, [2]string{"VM", capitalize(clean.VM)})
	if clean.Vault != "none" {
		rows = append(rows, [2]string{"Vault", capitalize(clean.Vault)})
	}
	if disk != "none" {
		rows = append(rows, [2]string{"Disk", capitalize(disk)})
	}
	if isUnconfirmed {
		rows = append(rows, [2]string{"Status", "Unknown"})
	}
	switch {
	case wasInterrupted():
		term.UIErr(stderr, "The trial in "+name+" was interrupted")
	case failure != nil:
		term.UIErr(stderr, term.ErrText(failure))
	case len(missing) != 0:
		term.UIErr(stderr, fmt.Sprintf("Cannot copy %d of %d -out paths out of %s", len(missing), len(outputs), name))
	case clean.Err != nil:
		term.UIErr(stderr, term.ErrText(clean.Err))
	case len(command) == 0:
		term.UIOK(stderr, "Ended the session in %s", name)
	default:
		term.UIOK(stderr, "Ran the command in %s", name)
	}
	term.UIRows(stderr, rows...)
	if hint := j.recovery(clean, disk, len(missing) != 0 && !*keep); hint != "" {
		fmt.Fprintf(stderr, "    %s %s\n", term.Paint(stderr, term.AnsiDim, "Hint:"), hint)
	}
	return rc
}

// recovery is the one hint after a trial that left something: how to copy
// the files that did not arrive, and how to remove what stays.
func (j *tryJob) recovery(c tryCleanup, disk string, copyLeft bool) string {
	// Each suggested command names the trial's own instance or vault ID,
	// so it refuses a VM or vault that took the name meanwhile. Without
	// the ID, only inspection is suggested.
	var steps []string
	known := j.instance != ""
	switch c.VM {
	case "stopped":
		steps = append(steps, "scuro rm -instance "+j.instance+" "+j.name)
	case "removed":
	default:
		steps = append(steps, "scuro stop -instance "+j.instance+" "+j.name)
	}
	if c.Vault == "kept" || c.Vault == "unknown" {
		if j.vaultID == "" {
			known = false
		}
		steps = append(steps, "scuro vault rm -id "+j.vaultID+" "+j.name)
	}
	// A disk is never removed from a hint: only its name identifies it,
	// and a disk that took the name since the trial would pass the same
	// check. A running VM's disk goes when it stops.
	remove := strings.Join(steps, " && ")
	running := c.VM != "removed" && c.VM != "stopped"
	switch {
	case disk == "kept" && c.VM != "running":
		return "A disk named " + j.name + " still exists. Scuro cannot confirm that it belongs to this trial. Check it with scuro disk ls before you remove anything"
	case disk == "unknown" && c.VM != "running":
		return "Scuro could not verify removal of the temporary disk for " + j.name + ". Check scuro storage ls and the journal of scuro-helper before you delete anything. An empty list does not prove the removal"
	case c.VM == "unknown" || !known && remove != "":
		return "Check the VM with scuro ps -a and its storage with scuro storage ls before deleting anything"
	case copyLeft && !running:
		// The files cannot be copied from a VM that is gone.
		if remove == "" {
			return "The trial VM was removed before all files were copied"
		}
		return "The trial VM was removed before all files were copied. Check what is left before you run " + remove
	case copyLeft && remove == "":
		return "Copy the files with scuro cp " + j.name + ":PATH DIR"
	case copyLeft:
		return "Copy the files with scuro cp " + j.name + ":PATH DIR. After verifying the copies, clean up with " + remove
	case remove == "":
		return ""
	case c.Err != nil:
		return "Check what is left before you run " + remove
	}
	return ""
}

// tryOutputs checks the -out paths: one base name each, and nothing with that
// name in the host directory yet, so a copy never replaces a file.
func tryOutputs(outs []string, dir string) ([]tryOutput, error) {
	if len(outs) == 0 {
		return nil, nil
	}
	if fi, err := os.Stat(dir); err != nil {
		return nil, err
	} else if !fi.IsDir() {
		return nil, fmt.Errorf("%s is not a directory", dir)
	}
	seen := map[string]bool{}
	var list []tryOutput
	for _, o := range outs {
		base := path.Base(path.Clean(o))
		if o == "" || base == "." || base == "/" || base == ".." {
			return nil, fmt.Errorf("-out %q names no file or directory", o)
		}
		if seen[base] {
			return nil, fmt.Errorf("two -out paths have the name %s", base)
		}
		seen[base] = true
		file := filepath.Join(dir, base)
		if _, err := os.Lstat(file); err == nil {
			return nil, fmt.Errorf("cannot copy %s to %s. The file exists", o, file)
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		list = append(list, tryOutput{Path: o, File: file})
	}
	return list, nil
}

// ready waits until the VM takes commands through its agent, and until sshd
// answers when the session or the copies use ssh. An interrupt ends the wait.
func (j *tryJob) ready(limit time.Duration, agent, session, keep bool) error {
	cancelHint := "Press Ctrl-C to cancel the " + j.task + " and start removing the temporary VM."
	if keep {
		cancelHint = "Press Ctrl-C to cancel the " + j.task + ". With -keep, Scuro leaves the VM running."
	}
	deadline := time.Now().Add(limit)
	wait := func(step func(io.Writer) error) error {
		g := &gate{w: j.log}
		done := make(chan error, 1)
		go func() { done <- step(g) }()
		select {
		case err := <-done:
			return err
		case <-j.ctx.Done():
			g.close()
			return nil
		}
	}
	if agent {
		uiProgress(j.log, "Waiting up to %s for the guest agent on %s to accept commands", limit, j.name)
		uiProgress(j.log, "%s", cancelHint)
		if err := wait(func(io.Writer) error { return waitExec(j.name, j.instance, time.Until(deadline)) }); err != nil {
			return err
		}
	}
	if !session && agent {
		return nil
	}
	vms, ok := listVMs(j.log)
	if !ok {
		return errors.New("cannot read the VM list")
	}
	v, ok := app.VMOfName(vms, j.name)
	if !ok || v.Instance != j.instance {
		return fmt.Errorf("%s stopped or changed. Read its log: scuro logs -n 20 %s", j.name, j.name)
	}
	port, err := sshPortOf(v, 0)
	if err != nil {
		return err
	}
	return wait(func(w io.Writer) error {
		if !sshWait(j.name, j.instance, port, time.Until(deadline), w, cancelHint) {
			return fmt.Errorf("SSH did not become available on %s", j.name)
		}
		return nil
	})
}

// sshTo is the scuro ssh command line that reaches this trial's own boot.
func (j *tryJob) sshTo() []string {
	if j.instance == "" {
		return []string{"ssh", j.name}
	}
	return []string{"ssh", "-instance", j.instance, j.name}
}

// sshCopy is the scuro cp command line for a copy over SSH to or from this
// trial's own boot. With -json it asks nothing: nobody is there to answer.
func (j *tryJob) sshCopy(paths ...string) []string {
	args := []string{"cp", "-transport", "ssh", "-r", "-json"}
	if j.instance != "" {
		args = append(args, "-instance", j.instance)
	}
	return append(append(args, "--"), paths...)
}

// copyIn copies files into the home directory of the command.
func (j *tryJob) copyIn(ins []string) error {
	dest := j.name + ":"
	if j.agent {
		a := cpArgs{recursive: true, instance: j.instance, paths: append(slices.Clone(ins), dest)}
		if handled, rc := agentCopy(j.ctx, a, j.name, j.log); !handled || rc != 0 {
			return fmt.Errorf("cannot copy the -in files into %s", j.name)
		}
		return nil
	}
	rc, err := selfRun(j.ctx, j.sshCopy(append(slices.Clone(ins), dest)...), nil, io.Discard, j.log)
	if err != nil || rc != 0 {
		return fmt.Errorf("cannot copy the -in files into %s", j.name)
	}
	return nil
}

// copyOut copies one output into a new directory next to its place on the
// host, checks that only that name arrived and moves it into place without
// replacing anything. Whatever comes out of a VM is untrusted: it cannot
// replace another file this way. Files that arrived but could not be moved
// into place stay in the new directory.
func (j *tryJob) copyOut(o tryOutput) *tryMissing {
	m := &tryMissing{Path: o.Path, File: o.File}
	missing := func(format string, a ...any) *tryMissing {
		m.Error = fmt.Sprintf(format, a...)
		return m
	}
	stage, err := os.MkdirTemp(filepath.Dir(o.File), ".scuro-try-")
	if err != nil {
		return missing("cannot copy %s out of %s: %v", o.Path, j.name, err)
	}
	keep := false
	defer func() {
		if !keep {
			os.RemoveAll(stage)
		}
	}()
	src := j.name + ":" + o.Path
	if j.agent {
		a := cpArgs{recursive: true, instance: j.instance, paths: []string{src, stage + "/"}}
		if handled, rc := agentCopy(j.ctx, a, j.name, j.log); !handled || rc != 0 {
			m.reported = handled
			return missing("cannot copy %s out of %s", o.Path, j.name)
		}
	} else if rc, err := selfRun(j.ctx, j.sshCopy(src, stage+"/"), nil, io.Discard, j.log); err != nil || rc != 0 {
		m.reported = err == nil
		return missing("cannot copy %s out of %s", o.Path, j.name)
	}
	base := filepath.Base(o.File)
	entries, err := os.ReadDir(stage)
	if err != nil {
		return missing("cannot copy %s out of %s: %v", o.Path, j.name, err)
	}
	if len(entries) != 1 || entries[0].Name() != base {
		return missing("the copy of %s out of %s held other names. Nothing was copied", o.Path, j.name)
	}
	if err := publishNoReplace(filepath.Join(stage, base), o.File); err != nil {
		keep = true
		m.Staged = stage
		if errors.Is(err, os.ErrExist) {
			return missing("cannot move %s to %s. The file exists. The copy stays in %s", o.Path, o.File, stage)
		}
		return missing("cannot move %s to %s: %v. The copy stays in %s", o.Path, o.File, err, stage)
	}
	return nil
}

// publishNoReplace moves src to dst in one step that fails when dst exists,
// for files and directories alike. A filesystem without that kind of rename
// gets a hard link for a file, which also fails when dst exists.
func publishNoReplace(src, dst string) error {
	err := atomicdir.RenameNoReplace(src, dst)
	if errors.Is(err, syscall.EINVAL) || errors.Is(err, syscall.ENOSYS) || errors.Is(err, errors.ErrUnsupported) {
		fi, lerr := os.Lstat(src)
		if lerr != nil || !fi.Mode().IsRegular() {
			return err
		}
		if err = os.Link(src, dst); err != nil {
			return err
		}
		return os.Remove(src)
	}
	return err
}

// execAgent runs the command through the guest agent of this instance.
func (j *tryJob) execAgent(argv []string, stdin io.Reader, stdout, stderr io.Writer, timeout time.Duration) (int, bool, error) {
	req := &proto.ExecRequest{Kind: proto.ExecRun, Argv: argv}
	if err := req.Validate(); err != nil {
		return 0, false, err
	}
	conn, err := dialExecInstance(app.DaemonSocket, j.name, req, j.instance)
	if err != nil {
		return 0, false, err
	}
	defer conn.Close()
	stop := context.AfterFunc(j.ctx, func() { conn.Close() })
	defer stop()
	code, timedOut, err := runExecSession(conn, stdin, stdout, stderr, timeout)
	if err != nil && j.ctx.Err() != nil {
		return 0, false, nil // interrupted; the caller reports it
	}
	return exitStatus(code), timedOut, err
}

// errUnconfirmed is a command over ssh whose end Scuro cannot confirm: the
// connection failed or was lost, and the guest left no exit record. The
// command may not have started, may have run, or may still run. Its exit
// status is unknown, also when ssh reported one.
type errUnconfirmed struct {
	name     string
	ssh      int           // the status of the ssh child
	deadline time.Duration // the -t limit when it ended the ssh child, or 0
}

func (e errUnconfirmed) Error() string {
	if e.deadline > 0 {
		return fmt.Sprintf("cannot confirm that the command ran in %s. The %s limit ended the SSH connection. Scuro could not read a valid exit status. The command may have run. Check its effects before retrying", e.name, e.deadline)
	}
	return fmt.Sprintf("cannot confirm that the command ran in %s. SSH exited with status %d. Scuro could not read a valid guest exit status. The command may have run. Check its effects before retrying", e.name, e.ssh)
}

// tryConfirmLimit is how long the read of a command's exit record may take.
const tryConfirmLimit = 30 * time.Second

// tryRecordMax caps the read of an exit record. A record is one status line,
// so anything longer is not one.
const tryRecordMax = 16

// sshWords quotes each word for the login shell, which gets the words
// joined into one line. This is not shellQuote, which doubles % for a
// ProxyCommand.
func sshWords(argv []string) string {
	quoted := make([]string, len(argv))
	for i, a := range argv {
		quoted[i] = "'" + strings.ReplaceAll(a, "'", `'\''`) + "'"
	}
	return strings.Join(quoted, " ")
}

// execSSH runs the command over ssh, in the login's home directory. The
// status of an ssh child cannot tell a command's own exit status from a
// failed connection (both can be 255), so the command runs in a subshell
// that writes its status to a record in the home directory, and a second
// ssh reads and removes the record. Without a record the result is
// errUnconfirmed: never a guest exit status.
func (j *tryJob) execSSH(argv []string, stdin io.Reader, stdout, stderr io.Writer, timeout time.Duration) (int, bool, error) {
	var b [8]byte
	rand.Read(b[:])
	record := `"$HOME/.scuro-try-exit-` + hex.EncodeToString(b[:]) + `"`
	line := "( " + sshWords(argv) + " ); s=$?; printf '%s\\n' \"$s\" > " + record + "; exit \"$s\""
	ctx := j.ctx
	if timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	rc, err := selfRun(ctx, append(j.sshTo(), line), stdin, stdout, stderr)
	if err != nil {
		return 0, false, err
	}
	if j.ctx.Err() != nil {
		return rc, false, nil // interrupted; the caller reports it
	}
	// A time limit that ended the ssh child says nothing about the guest:
	// the command may not have been delivered yet, or may still run. Only
	// the record tells, as after any other end of the connection.
	var limit time.Duration
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		limit = timeout
	}
	cctx, cancel := context.WithTimeout(j.ctx, tryConfirmLimit)
	defer cancel()
	out := &capped{max: tryRecordMax}
	crc, err := selfRun(cctx, append(j.sshTo(), "cat "+record+" && rm -f "+record), nil, out, io.Discard)
	if j.ctx.Err() != nil {
		return rc, false, nil
	}
	code, perr := strconv.Atoi(strings.TrimSpace(out.String()))
	if err != nil || crc != 0 || out.cut || perr != nil || code < 0 || code > 255 {
		return 0, limit > 0, errUnconfirmed{name: j.name, ssh: rc, deadline: limit}
	}
	// The record wins over the ssh status: a connection that broke after
	// the command ended still reports 255, and a command that ended as the
	// time limit did reports its own status.
	return code, false, nil
}

// diskState looks up the disk copy of the trial VM: "kept" when it is
// there, "removed" (or "none" for an image that may have had no disk) when
// it is not, and "unknown" when the lookup fails or the disk's record
// cannot be read.
func (j *tryJob) diskState(imported bool, vm string) string {
	return diskStateOf(app.DaemonCall, j.name, imported, vm)
}

// diskStateOf asks the helper about the one disk called name. A disk whose
// record cannot be read may still hold data, so it is "unknown", never
// "removed". The helper answers no row only when no disk of the caller's
// stays under the name: its owner evidence outlasts the record while a disk
// is deleted, and another user's disk is answered the same as an absent one.
func diskStateOf(be app.Backend, name string, imported bool, vm string) string {
	r, err := be(helperipc.Request{Op: helperipc.OpDisks, Name: name})
	if err != nil || r.Error != "" {
		return "unknown"
	}
	for _, d := range r.Disks {
		if d.Name != name {
			continue
		}
		// A trial's disk copy is always fresh-every-run. A kept disk of
		// the name is another VM's, which took the name since, or one
		// whose record cannot be read: the copy's fate is not known.
		if d.Unreadable || !d.Ephemeral {
			return "unknown"
		}
		return "kept"
	}
	if imported && vm != "running" {
		return "removed"
	}
	return "none"
}

// session opens an interactive ssh session in the VM.
func (j *tryJob) session(stdin io.Reader, stdout, stderr io.Writer) (int, error) {
	return selfRun(j.ctx, j.sshTo(), stdin, stdout, stderr)
}

// stop stops this instance cleanly. A VM that is still starting, such as a
// Debian machine that installs its system, cannot answer a clean stop. Then
// it is turned off at once. That stop names the instance too, and the daemon
// and the helper check it as they act, so a VM that took the name meanwhile
// is never touched.
func (j *tryJob) stop() error {
	r, err := app.DaemonCall(helperipc.Request{Op: helperipc.OpStop, Name: j.name, ExpectedInstance: j.instance})
	if err != nil {
		return fmt.Errorf("cannot stop %s: %w", j.name, err)
	}
	if r.Error == "" {
		return nil
	}
	clean := capitalize(term.WithoutComponent(r.Error))
	if _, ours, err := j.listed(); err == nil && !ours {
		return nil // it stopped meanwhile
	}
	uiProgress(j.log, "Turning off %s. It did not answer the clean stop", j.name)
	r, err = app.DaemonCall(helperipc.Request{Op: helperipc.OpStop, Name: j.name, ExpectedInstance: j.instance, Force: true})
	switch {
	case err != nil:
		return fmt.Errorf("cannot stop %s: %w", j.name, err)
	case r.Error != "":
		return fmt.Errorf("cannot stop %s. %s. %s", j.name, clean, capitalize(term.WithoutComponent(r.Error)))
	}
	return nil
}

// listed reads the VM list and reports whether this trial's instance still
// runs. A reply with an error is an error here: its empty list proves
// nothing. A stopped saved VM is listed without an instance, so stopped
// reports a stopped definition under the name.
func (j *tryJob) listed() (stopped, ours bool, err error) {
	r, err := app.DaemonCall(helperipc.Request{Op: helperipc.OpList, All: true, SkipHealth: true})
	if err != nil {
		return false, false, fmt.Errorf("cannot read the VM list: %w", err)
	}
	if r.Error != "" {
		return false, false, fmt.Errorf("cannot read the VM list. %s", capitalize(term.WithoutComponent(r.Error)))
	}
	v, ok := app.VMOfName(r.VMs, j.name)
	switch {
	case !ok:
		return false, false, nil
	case app.State(v) == helperipc.StateStopped:
		return true, false, nil
	}
	return false, v.Instance == j.instance, nil
}

// remove stops this instance and removes its definition and its vault. It
// reports only what the daemon confirmed. The definition goes with the stop,
// because the VM was started with -forget-on-stop.
func (j *tryJob) remove() tryCleanup {
	uiProgress(j.log, "Removing %s", j.name)
	c := tryCleanup{VM: "unknown", Vault: "kept"}
	if j.vaultID == "" {
		c.Vault = "none"
	}
	fail := func(err error) tryCleanup {
		if c.Vault == "kept" && c.VM == "unknown" {
			c.Vault = "unknown"
		}
		c.Err = err
		return c
	}
	stopped, ours, err := j.listed()
	if err != nil {
		return fail(err)
	}
	if ours {
		stopErr := j.stop()
		if stopped, ours, err = j.listed(); err != nil {
			return fail(errors.Join(stopErr, err))
		}
		if ours {
			c.VM = "running"
			if stopErr == nil {
				stopErr = fmt.Errorf("%s still runs after its stop", j.name)
			}
			return fail(stopErr)
		}
	}
	c.VM = "removed"
	if stopped {
		// A VM that stopped by itself can leave its definition. The daemon
		// removes it only when it is still this instance's.
		r, err := app.DaemonCall(helperipc.Request{Op: helperipc.OpRemove, Name: j.name, ExpectedInstance: j.instance})
		if err == nil && r.Error != "" {
			err = errors.New(term.WithoutComponent(r.Error))
		}
		if err != nil {
			c.VM = "stopped"
			return fail(fmt.Errorf("cannot remove the definition of %s: %w", j.name, err))
		}
	}
	if j.vaultID == "" {
		return c
	}
	r, err := app.DaemonCall(helperipc.Request{Op: helperipc.OpVaultRemove, Name: j.name, ExpectedVaultID: j.vaultID})
	if err == nil && r.Error != "" {
		err = errors.New(term.WithoutComponent(r.Error))
	}
	if err != nil {
		return fail(fmt.Errorf("cannot remove the vault of %s: %w", j.name, err))
	}
	c.Vault = "removed"
	return c
}
