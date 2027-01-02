//go:build unix

package main

import (
	"bytes"
	"cmp"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	passed = "pass"
	failed = "fail"
	noted  = "note" // no right or wrong: it answers a question
)

type result struct {
	Test    string  `json:"test"`
	Result  string  `json:"result"`
	Detail  string  `json:"detail"`
	Seconds float64 `json:"seconds"`
}

// errNote is the answer of a test that only asks a question.
type errNote string

func (e errNote) Error() string { return string(e) }

func (l *lab) runAll() []result {
	var all []result
	test := func(name string, f func() (string, error)) bool {
		begin := time.Now()
		detail, err := f()
		r := result{Test: name, Result: passed, Detail: detail, Seconds: time.Since(begin).Round(10 * time.Millisecond).Seconds()}
		var note errNote
		switch {
		case errors.As(err, &note):
			r.Result, r.Detail = noted, string(note)
		case err != nil:
			r.Result, r.Detail = failed, strings.TrimSpace(detail+" "+err.Error())
		}
		fmt.Printf("%-5s %-34s %6.1f s  %s\n", r.Result, r.Test, r.Seconds, strings.ReplaceAll(r.Detail, "\n", "\n"+strings.Repeat(" ", 51)))
		all = append(all, r)
		return err == nil
	}

	var a, b *guest
	started := test("Start", func() (string, error) {
		var err error
		if a, err = l.start("one"); err != nil {
			return "", err
		}
		return l.expect(a, "", "uname", "-srm")
	})
	if started {
		test("Root and scratch disk", func() (string, error) { return l.disks(a) })
		test("Clock", func() (string, error) {
			behind, err := l.behind(a)
			if err == nil && (behind < -5 || behind > 5) {
				err = errors.New("no TLS certificate is valid with a wrong clock")
			}
			return fmt.Sprintf("%.1f s behind", behind), err
		})
		test("No network device", func() (string, error) { return l.expect(a, "lo", "ls", "/sys/class/net") })
		test("Large input and output", func() (string, error) { return l.transfer(a) })
		test("Read-only site", func() (string, error) {
			if _, err := l.expect(a, "200", site("https://deb.debian.org/debian/")...); err != nil {
				return "", err
			}
			_, err := l.expect(a, "403", site("-d", "x", "https://deb.debian.org/debian/")...)
			return "a page is allowed, an upload is refused", err
		})
		test("Other site", func() (string, error) {
			out, err := l.exec(a, 90*time.Second, nil, site("https://example.com/")...)
			if err == nil && out.status == 0 {
				return "", errors.New("the VM reached a site that its policy does not allow")
			}
			return out.stderr, err
		})
		test("Pause and resume", func() (string, error) { return l.pause(a) })
		if test("Second VM", func() (string, error) {
			var err error
			b, err = l.start("two")
			return "", err
		}) {
			test("Two VMs stay apart", func() (string, error) { return l.apart(a, b) })
			test("Clean stop", func() (string, error) { return l.stop(b) })
			test("New start of the same VM", func() (string, error) { return l.again(a, b) })
		}
		test("Power button", func() (string, error) { return "", l.powerButton(a) })
		test("Forced stop", func() (string, error) {
			c, err := l.start("three")
			if err != nil {
				return "", err
			}
			if _, err := c.ask("stop", 0, 20*time.Second); err != nil {
				return "", err
			}
			return "", c.wait(5 * time.Second)
		})
		test("End of scuro-vz", func() (string, error) { return "", l.crash() })
	}
	test("Changed root", func() (string, error) { return "", l.changedRoot() })
	test("Sandbox of scuro-vz", func() (string, error) { return "", l.sandbox() })
	return all
}

// site is a command that shows the status of a web request.
func site(args ...string) []string {
	return append([]string{"curl", "-sSm", "60", "-o", "/dev/null", "-w", "%{http_code}"}, args...)
}

// expect runs a command that must succeed, with this output if want is not empty.
func (l *lab) expect(g *guest, want string, argv ...string) (string, error) {
	out, err := l.exec(g, 90*time.Second, nil, argv...)
	switch {
	case err != nil:
		return "", err
	case out.status != 0:
		return "", fmt.Errorf("status %d: %s", out.status, out.stderr)
	case want != "" && out.stdout != want:
		return "", fmt.Errorf("got %q, want %q", out.stdout, want)
	}
	return out.stdout, nil
}

func (l *lab) disks(g *guest) (string, error) {
	mounts, err := l.expect(g, "", "cat", "/proc/mounts")
	if err != nil {
		return "", err
	}
	var root, scratch []string
	for line := range strings.Lines(mounts) {
		switch f := strings.Fields(line); f[1] {
		case "/":
			root = f
		case "/scratch":
			scratch = f
		}
	}
	if len(root) < 4 || root[2] != "erofs" || !strings.HasPrefix(root[3], "ro") {
		return "", fmt.Errorf("the root is %q", root)
	}
	if len(scratch) < 4 || !strings.HasPrefix(scratch[0], "/dev/dm-") {
		return "", fmt.Errorf("the scratch disk is not encrypted: %q", scratch)
	}
	return "root read-only and checked, scratch encrypted", nil
}

func (l *lab) transfer(g *guest) (string, error) {
	data := make([]byte, 64<<20)
	rand.Read(data)
	begin := time.Now()
	out, err := l.exec(g, 2*time.Minute, bytes.NewReader(data), "sha256sum")
	if err != nil {
		return "", err
	}
	if want := fmt.Sprintf("%x  -", sha256.Sum256(data)); out.stdout != want {
		return "", fmt.Errorf("got %q, want %q", out.stdout, want)
	}
	in := time.Since(begin)
	begin = time.Now()
	out, err = l.exec(g, 2*time.Minute, nil, "head", "-c", "67108864", "/dev/zero")
	if err != nil || len(out.stdout) != 64<<20 {
		return "", fmt.Errorf("%d bytes came back, %v", len(out.stdout), err)
	}
	return fmt.Sprintf("in %.0f MiB/s, out %.0f MiB/s", 64/in.Seconds(), 64/time.Since(begin).Seconds()), nil
}

func (l *lab) pause(g *guest) (string, error) {
	if _, err := g.ask("pause", 0, 20*time.Second); err != nil {
		return "", err
	}
	_, answered := l.exec(g, 3*time.Second, nil, "/bin/true")
	if _, err := g.ask("resume", 0, 20*time.Second); err != nil {
		return "", err
	}
	if answered == nil {
		return "", errors.New("the paused VM ran a command")
	}
	behind, err := l.behind(g)
	if err != nil {
		return "", fmt.Errorf("after the pause: %w", err)
	}
	return fmt.Sprintf("the clock of the VM is %.1f s behind after the pause", behind), nil
}

// behind is the difference between the clock of a VM and that of this computer.
func (l *lab) behind(g *guest) (float64, error) {
	text, err := l.expect(g, "", "date", "+%s.%N")
	if err != nil {
		return 0, err
	}
	clock, err := strconv.ParseFloat(text, 64)
	return float64(time.Now().UnixMilli())/1000 - clock, err
}

// apart runs commands in both VMs at the same time. Each one must answer for itself.
func (l *lab) apart(a, b *guest) (string, error) {
	for _, g := range []*guest{a, b} {
		if _, err := l.expect(g, "", "sh", "-c", "echo "+g.vm.Name+" > /scratch/name"); err != nil {
			return "", err
		}
	}
	errs := make([]error, 8)
	var wg sync.WaitGroup
	for i := range errs {
		g := []*guest{a, b}[i%2]
		wg.Go(func() {
			for n := 0; n < 8 && errs[i] == nil; n++ {
				_, errs[i] = l.expect(g, g.vm.Name, "cat", "/scratch/name")
			}
		})
	}
	wg.Wait()
	return "64 commands, 8 at the same time", errors.Join(errs...)
}

// stop ends a VM through its agent while a command runs in it.
func (l *lab) stop(g *guest) (string, error) {
	command := make(chan error, 1)
	go func() {
		out, err := l.exec(g, 5*time.Minute, nil, "sh", "-c", "touch /scratch/runs; exec sleep 100")
		if err == nil && out.status == 0 {
			err = errors.New("the command ended as if nothing had happened")
		} else {
			err = nil
		}
		command <- err
	}()
	if _, err := l.expect(g, "", "sh", "-c", "while ! [ -e /scratch/runs ]; do sleep 0.2; done"); err != nil {
		return "", err
	}
	if err := l.router.ShutdownInstance(g.vm.Name, g.vm.Instance); err != nil {
		return "", err
	}
	if err := g.wait(30 * time.Second); err != nil {
		return "", err
	}
	if c, err := l.h.Dial(g.cid, 1, time.Second); err == nil {
		c.Close()
		return "", errors.New("the number of the stopped VM still leads to a VM")
	}
	select {
	case err := <-command:
		return "its running command ended too", err
	case <-time.After(5 * time.Second):
		return "", errors.New("a command still waits for the stopped VM")
	}
}

// again starts a VM with the name of one that stopped. Nothing of the old one stays.
func (l *lab) again(a, old *guest) (string, error) {
	g, err := l.start(old.vm.Name)
	if err != nil {
		return "", err
	}
	defer g.kill()
	if g.cid == old.cid || bytes.Equal(g.vm.Key(), old.vm.Key()) {
		return "", errors.New("the new VM has the number or the key of the old one")
	}
	if _, err := l.expect(g, "", "test", "!", "-e", "/scratch/name"); err != nil {
		return "", fmt.Errorf("the scratch disk is not new: %w", err)
	}
	if _, err := l.exec(old, 5*time.Second, nil, "/bin/true"); err == nil {
		return "", errors.New("a command for the old VM ran in the new one")
	}
	_, err = l.expect(a, a.vm.Name, "cat", "/scratch/name")
	return "another number and key, an empty scratch disk", err
}

func (l *lab) powerButton(g *guest) error {
	defer g.kill()
	if _, err := g.ask("request_stop", 0, 20*time.Second); err != nil {
		return errNote("refused: " + err.Error())
	}
	if err := g.wait(20 * time.Second); err != nil {
		return errNote(err.Error())
	}
	return errNote("the guest stopped")
}

// vmProcesses are the processes in which the framework runs VMs.
func vmProcesses() []string {
	out, _ := exec.Command("pgrep", "-f", "com.apple.Virtualization.VirtualMachine").Output()
	return strings.Fields(string(out))
}

// crash ends scuro-vz while its VM runs. The VM must not go on without an owner.
func (l *lab) crash() error {
	others := vmProcesses()
	g, err := l.start("four")
	if err != nil {
		return err
	}
	left := func() (pids []string) {
		for _, pid := range vmProcesses() {
			if !slices.Contains(others, pid) {
				pids = append(pids, pid)
			}
		}
		return pids
	}
	running := len(left())
	g.kill()
	begin := time.Now()
	if runtime.GOOS != "darwin" {
		return errNote("only a Mac can answer this")
	}
	for len(left()) > 0 {
		if time.Since(begin) > 30*time.Second {
			return errors.New("the VM still runs 30 seconds after the end of scuro-vz")
		}
		time.Sleep(50 * time.Millisecond)
	}
	return errNote(fmt.Sprintf("the VM had %d processes of its own, and %.1f s after the end of scuro-vz it has none", running, time.Since(begin).Seconds()))
}

// changedRoot expects another root than the one on the disk, as after a change of the
// disk. The VM must not start its agent. What happens next shows how the framework
// reports a guest that panics and asks for a reset.
func (l *lab) changedRoot() error {
	verity := l.image.Verity
	last := "0"
	if strings.HasSuffix(verity.RootHash, "0") {
		last = "1"
	}
	verity.RootHash = verity.RootHash[:len(verity.RootHash)-1] + last
	g, err := l.boot("five", verity)
	if err != nil {
		return err
	}
	defer g.kill()
	end := g.wait(20 * time.Second)
	if g.vm.Key() != nil {
		return errors.New("the agent of a changed image connected")
	}
	select {
	case <-g.ended:
		return errNote(fmt.Sprintf("the VM did not start its agent and ended: %v", cmp.Or(end, errors.New("the framework gives no reason"))))
	default:
		return errNote("the VM did not start its agent, and it did not end by itself")
	}
}

// sandbox asks scuro-vz to open a connection to this computer. Without the App Sandbox,
// "Connection refused" is the normal answer, because nothing listens there.
func (l *lab) sandbox() error {
	facts, err := framework(l.program)
	if err != nil {
		return err
	}
	out, err := run(l.program, "reach", "127.0.0.1", "9")
	switch {
	case err != nil:
		return err
	case facts["sandboxed"] != true:
		return errNote("this scuro-vz does not have one. A connection: " + out)
	case out != "Operation not permitted":
		return errors.New("scuro-vz is in the sandbox, but it can use the network: " + out)
	}
	return nil
}

// framework is what scuro-vz says about this computer.
func framework(program string) (map[string]any, error) {
	out, err := run(program, "facts")
	if err != nil {
		return nil, err
	}
	var facts map[string]any
	return facts, json.Unmarshal([]byte(out), &facts)
}

func hostFacts(program string) map[string]any {
	facts := map[string]any{"os": runtime.GOOS + "/" + runtime.GOARCH}
	if f, err := framework(program); err == nil {
		facts["framework"] = f
	}
	for name, args := range map[string][]string{
		"model": {"sysctl", "-n", "hw.model"}, "processor": {"sysctl", "-n", "machdep.cpu.brand_string"},
		"version": {"sw_vers", "-productVersion"}, "build": {"sw_vers", "-buildVersion"},
	} {
		if out, err := run(args[0], args[1:]...); err == nil && out != "" {
			facts[name] = out
		}
	}
	return facts
}
