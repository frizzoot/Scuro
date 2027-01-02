//go:build unix

// Mac tests Scuro VMs on a Mac with Apple silicon, without a Scuro host. It is for the
// decision in docs/design/macos-engine.md. See README.md for the steps.
//
// It checks a signed image as the helper does, starts its VMs with scuro-vz and uses the
// router of Scuro for everything that goes in and out.
package main

import (
	"cmp"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"scuro/internal/chansec"
	"scuro/internal/daemon"
	"scuro/internal/helper"
	"scuro/internal/policy"
	"scuro/internal/proto"
	"scuro/internal/router"
	"scuro/internal/vm"
)

type lab struct {
	program string // scuro-vz
	dir     string // for the files of this run
	kernel  string // not compressed
	name    string // of the image
	image   *helper.Image
	console string // what the kernel calls the console, if not the serial port of QEMU

	h      *hypervisor
	vms    *daemon.Registry
	router *router.Router
}

func main() {
	if err := tests(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "Error:", err)
		os.Exit(1)
	}
}

func tests(args []string) error {
	fs := flag.NewFlagSet("mac", flag.ContinueOnError)
	program := fs.String("program", "", "the program that starts VMs")
	images := fs.String("images", "", "directory with the images")
	image := fs.String("image", "workbench", "name of the image")
	keys := fs.String("keys", "", "directory with the public keys that sign images")
	work := fs.String("work", "/private/tmp/scuro-mac", "directory for the disks of the VMs")
	kernel := fs.String("kernel", "", "another kernel than the signed one of the image")
	console := fs.String("console", "", "console of the kernel, such as hvc0")
	report := fs.String("report", "", "file for the results. The log of the router gets the same name with .log")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *program == "" || *images == "" || *keys == "" || fs.NArg() != 0 {
		return errors.New("-program, -images and -keys are necessary")
	}
	trusted, err := helper.LoadTrustedKeys(*keys, false)
	if err != nil {
		return err
	}
	img, err := helper.LoadImage(*images, *image, false, trusted)
	if err != nil {
		return err
	}
	if img.Disk != nil || img.Needs.Vault {
		return fmt.Errorf("the image %s needs a vault or is an imported disk. These tests are for images such as workbench", *image)
	}
	log := io.Discard
	if *report != "" {
		f, err := os.Create(*report + ".log")
		if err != nil {
			return err
		}
		defer f.Close()
		log = f
	}
	dir, err := os.MkdirTemp(*work, "run-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	l, err := newLab(*program, dir, *image, img, cmp.Or(*kernel, img.Kernel), *console, log)
	if err != nil {
		return err
	}
	defer l.close()
	fmt.Printf("Image %s, signed by %s, %s\n", *image, img.Signer, img.ManifestDigest)
	results := l.runAll()
	if *report != "" {
		data, err := json.MarshalIndent(map[string]any{
			"host": hostFacts(*program), "image": *image, "manifest": img.ManifestDigest, "agent": img.AgentSHA256,
			"kernel": img.KernelSHA256, "other_kernel": *kernel != "", "console": *console, "results": results,
		}, "", "  ")
		if err != nil {
			return err
		}
		if err := os.WriteFile(*report, append(data, '\n'), 0o644); err != nil {
			return err
		}
	}
	for _, r := range results {
		if r.Result == failed {
			return errors.New("some tests failed")
		}
	}
	return nil
}

func newLab(program, dir, name string, img *helper.Image, kernel, console string, log io.Writer) (*lab, error) {
	l := &lab{program: program, dir: dir, name: name, image: img, console: console, h: newHypervisor(), vms: daemon.NewRegistry(),
		kernel: filepath.Join(dir, "kernel")}
	if err := unpack(kernel, l.kernel); err != nil {
		return nil, fmt.Errorf("the kernel: %w", err)
	}
	id, err := chansec.NewIdentity("router")
	if err != nil {
		return nil, err
	}
	l.router = router.New(l.vms, slog.New(slog.NewTextHandler(log, nil)))
	l.router.ID = id
	l.router.DialVM = l.dial
	requests, err := l.h.Listen(proto.PortConnect)
	if err != nil {
		return nil, err
	}
	enrollments, err := l.h.Listen(proto.PortControl)
	if err != nil {
		return nil, err
	}
	go l.router.Serve(requests, l.h.PeerCID)
	go l.router.ServeEnroll(enrollments, l.h.PeerCID)
	return l, nil
}

func (l *lab) close() {
	l.h.mu.Lock()
	var left []*machine
	for _, m := range l.h.machines {
		left = append(left, m)
	}
	l.h.mu.Unlock()
	for _, m := range left {
		m.kill()
	}
}

// unpack copies a kernel. Apple's boot loader does not take the compressed one that
// QEMU starts on ARM.
func unpack(from, to string) error {
	in, err := os.Open(from)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.Create(to)
	if err != nil {
		return err
	}
	defer out.Close()
	var magic [2]byte
	if _, err := in.ReadAt(magic[:], 0); err != nil {
		return err
	}
	var r io.Reader = in
	if magic == [2]byte{0x1f, 0x8b} {
		if r, err = gzip.NewReader(in); err != nil {
			return err
		}
	}
	if _, err := io.Copy(out, io.LimitReader(r, 256<<20)); err != nil {
		return err
	}
	return out.Close()
}

const labPolicy = `{"version":1,"name":%q,"image":{"name":%q,"min_tier":"native"},
"resources":{"vcpus":2,"memory_mib":1024,"scratch_mib":1024},"gpu":{"mode":"none"},
"network":{"host_exec":true,"egress":[{"host":"deb.debian.org","ports":[443],"access":"read_only"}]}}`

// guest is one VM that the router knows.
type guest struct {
	*machine
	vm  *router.VM
	log string
}

// start runs a VM and waits until its agent takes commands.
func (l *lab) start(name string) (*guest, error) {
	g, err := l.boot(name, l.image.Verity)
	if err != nil {
		return nil, err
	}
	for end := time.Now().Add(time.Minute); ; time.Sleep(200 * time.Millisecond) {
		err := errors.New("its agent did not connect")
		if g.vm.Key() != nil {
			var out output
			if out, err = l.exec(g, 5*time.Second, nil, "/bin/true"); err == nil && out.status == 0 {
				return g, nil
			}
		}
		select {
		case <-g.ended:
			return nil, fmt.Errorf("the VM ended before it took a command: %w%s", cmp.Or(g.err, errors.New("it stopped by itself")), g.lastLines())
		default:
		}
		if time.Now().After(end) {
			g.kill()
			return nil, fmt.Errorf("the VM takes no commands after one minute: %w%s", err, g.lastLines())
		}
	}
}

// boot runs a VM whose root must have these checksums. It gets the command line, the
// disks and the router that it has on Linux.
func (l *lab) boot(name string, verity vm.Verity) (*guest, error) {
	pol, err := policy.Parse([]byte(fmt.Sprintf(labPolicy, name, l.name)))
	if err != nil {
		return nil, err
	}
	dir, err := os.MkdirTemp(l.dir, name+"-")
	if err != nil {
		return nil, err
	}
	c := vm.Config{RootImage: l.image.Root, Verity: verity, Scratch: filepath.Join(dir, "scratch.raw"), TrustKey: chansec.EncodePin(l.router.ID.Public)}
	c.FromPolicy(pol)
	scratch, err := os.OpenFile(c.Scratch, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	err = errors.Join(scratch.Truncate(int64(pol.Resources.ScratchMiB)<<20), scratch.Close())
	if err != nil {
		return nil, err
	}
	line := c.KernelCmdline()
	if l.console != "" {
		_, rest, _ := strings.Cut(line, " ")
		line = "console=" + l.console + " " + rest
	}
	g := &guest{log: filepath.Join(dir, "console.log")}
	g.machine, err = l.h.start(l.program, setup{
		Kernel: l.kernel, CommandLine: line, Console: g.log, CPUs: c.VCPUs, MemoryMiB: c.MemoryMiB,
		Disks: []disk{{Path: c.RootImage, Serial: "scuro-root", ReadOnly: true}, {Path: c.Scratch, Serial: "scuro-scratch"}},
		Ports: []uint32{proto.PortConnect, proto.PortControl},
	}, func(cid uint32) {
		g.vm = &router.VM{Name: name, Instance: fmt.Sprintf("%032x", cid), CID: cid, Policy: pol, Secure: true, Owner: os.Getuid()}
		l.vms.Add(g.vm)
	})
	if err != nil {
		return nil, err
	}
	return g, nil
}

func (l *lab) dial(ctx context.Context, cid uint32) (net.Conn, error) {
	timeout := 5 * time.Second
	if end, ok := ctx.Deadline(); ok {
		timeout = time.Until(end)
	}
	return l.h.Dial(cid, proto.ServicePort, timeout)
}

// lastLines is the end of the console, for an error.
func (g *guest) lastLines() string {
	data, _ := os.ReadFile(g.log)
	text := strings.TrimSpace(string(data))
	if text == "" {
		return "\n(The console is empty)"
	}
	return "\n" + text[max(0, len(text)-2000):]
}

type output struct {
	status         int32
	stdout, stderr string
}

// exec runs a command in a VM through the router, as scuro exec does.
func (l *lab) exec(g *guest, timeout time.Duration, stdin io.Reader, argv ...string) (output, error) {
	here, there := net.Pipe()
	defer here.Close()
	here.SetDeadline(time.Now().Add(timeout))
	code := make(chan string, 1)
	go func() {
		defer there.Close()
		l.router.ServeHostExec(there, g.vm.Name, g.vm.Instance, proto.ExecRequest{Argv: argv}, func(c, text string) error {
			if c != proto.CodeOK {
				c += " " + text
			}
			code <- c
			return nil
		})
	}()
	var out output
	select {
	case c := <-code:
		if c != proto.CodeOK {
			return out, errors.New(c)
		}
	case <-time.After(timeout):
		return out, os.ErrDeadlineExceeded
	}
	go func() {
		w := proto.ExecFrameWriter{W: here}
		if stdin != nil {
			buf := make([]byte, proto.MaxExecChunk)
			for {
				n, err := stdin.Read(buf)
				if n > 0 && w.WriteFrame(proto.ExecStdin, buf[:n]) != nil {
					return
				}
				if err != nil {
					break
				}
			}
		}
		w.WriteFrame(proto.ExecStdinEOF, nil)
	}()
	var stdout, stderr strings.Builder
	frames := proto.ExecFrameReader{R: here}
	for {
		ch, data, err := frames.ReadFrame()
		if err != nil {
			return out, err
		}
		switch ch {
		case proto.ExecStdout:
			stdout.Write(data)
		case proto.ExecStderr:
			stderr.Write(data)
		case proto.ExecExit:
			out.stdout, out.stderr = strings.TrimSpace(stdout.String()), strings.TrimSpace(stderr.String())
			out.status, err = proto.ParseExecStatus(data)
			return out, err
		}
	}
}
