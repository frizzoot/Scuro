package cli

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"scuro/internal/app"
	"scuro/internal/daemon"
	"scuro/internal/helperipc"
	"scuro/internal/imagebuild"
	"scuro/internal/policy"
	"scuro/internal/proto"
	"scuro/internal/roottar"
	"scuro/internal/translation"
	"scuro/internal/workload"
)

func builderTarFixture(t *testing.T) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, dir := range []string{".", "etc", "usr", "usr/lib", "var", "var/lib", "var/lib/dpkg"} {
		if err := tw.WriteHeader(&tar.Header{Name: dir, Typeflag: tar.TypeDir, Mode: 0o755, Format: tar.FormatPAX}); err != nil {
			t.Fatal(err)
		}
	}
	const status = "Package: curl\nStatus: install ok installed\nVersion: 8.14.1-2\nArchitecture: amd64\n"
	if err := tw.WriteHeader(&tar.Header{Name: "var/lib/dpkg/status", Size: int64(len(status)), Mode: 0o644, Format: tar.FormatPAX}); err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(tw, status); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// builderNoExit in place of an exit status: the connection closes before it.
const builderNoExit = -1000

type fakeBuilderDaemon struct {
	mu           sync.Mutex
	images       []helperipc.ImageInfo
	running      *helperipc.VMInfo
	startReq     helperipc.Request
	startedPol   *policy.Policy
	execReqs     []helperipc.Request
	stopReqs     []helperipc.Request
	vaultRmReqs  []helperipc.Request
	prepareCode  int32
	prepareBlock chan struct{}
	prepareHit   chan struct{}
	exportData   []byte
	exportCode   int32
	vaultRmErr   string
}

func startFakeBuilderDaemon(t *testing.T, d *fakeBuilderDaemon) {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "scuro-bld-")
	if err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(dir, "d.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	old := app.DaemonSocket
	app.DaemonSocket = sock
	t.Cleanup(func() {
		app.DaemonSocket = old
		l.Close()
		os.RemoveAll(dir)
	})
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go d.serve(c)
		}
	}()
}

func (d *fakeBuilderDaemon) serve(c net.Conn) {
	defer c.Close()
	var req helperipc.Request
	if err := proto.ReadMax(c, daemon.TypeRequest, &req, helperipc.MaxFrame); err != nil {
		return
	}
	reply := func(r helperipc.Response) {
		_ = proto.WriteMax(c, daemon.TypeResponse, r, helperipc.MaxFrame)
	}

	switch req.Op {
	case helperipc.OpImages:
		d.mu.Lock()
		imgs := append([]helperipc.ImageInfo(nil), d.images...)
		d.mu.Unlock()
		reply(helperipc.Response{Images: imgs})
	case helperipc.OpStart:
		p, perr := policy.Parse([]byte(req.Policy))
		if perr != nil {
			reply(helperipc.Response{Error: perr.Error()})
			return
		}
		vm := helperipc.VMInfo{
			Name:      p.Name,
			Image:     req.Image,
			Instance:  "BLDRUNAAAAAAAAAAAAAAAAAAAA",
			VaultID:   "BLDVAULTAAAAAAAAAAAAAAAAAA",
			State:     helperipc.StateRunning,
			ExecState: "ready",
		}
		d.mu.Lock()
		d.startReq = req
		d.startedPol = p
		d.running = &vm
		d.mu.Unlock()
		reply(helperipc.Response{VMs: []helperipc.VMInfo{vm}})
	case helperipc.OpList:
		d.mu.Lock()
		var vms []helperipc.VMInfo
		if d.running != nil {
			vms = append(vms, *d.running)
		}
		d.mu.Unlock()
		reply(helperipc.Response{VMs: vms})
	case helperipc.OpExec:
		d.mu.Lock()
		d.execReqs = append(d.execReqs, req)
		vm := d.running
		prepCode := d.prepareCode
		prepBlock := d.prepareBlock
		prepHit := d.prepareHit
		exportData := d.exportData
		exportCode := d.exportCode
		d.mu.Unlock()
		if vm == nil || req.ExpectedInstance != vm.Instance {
			reply(helperipc.Response{Error: "instance changed", ExecCode: proto.CodeInstanceChanged})
			return
		}
		if req.Exec != nil && req.Exec.Kind == proto.ExecCheck {
			reply(helperipc.Response{})
			return
		}
		reply(helperipc.Response{})
		fw := proto.ExecFrameWriter{W: c}
		if req.Exec != nil && len(req.Exec.Argv) >= 5 && req.Exec.Argv[4] == "scuro-builder" {
			if prepHit != nil {
				select {
				case <-prepHit:
				default:
					close(prepHit)
				}
			}
			if prepBlock != nil {
				// Wait until client closes connection or test unblocks.
				done := make(chan struct{})
				go func() {
					var b [1]byte
					for {
						if _, err := c.Read(b[:]); err != nil {
							close(done)
							return
						}
					}
				}()
				select {
				case <-prepBlock:
				case <-done:
					return
				}
			}
			_ = fw.WriteFrame(proto.ExecStdout, []byte("mmdebstrap ok\n"))
			if prepCode == builderNoExit {
				return
			}
			_ = fw.WriteFrame(proto.ExecExit, proto.ExecStatus(prepCode))
			return
		}
		// Export command: stream PAX tar in chunks, then exit code.
		for off := 0; off < len(exportData); off += 1024 {
			end := min(off+1024, len(exportData))
			if err := fw.WriteFrame(proto.ExecStdout, exportData[off:end]); err != nil {
				return
			}
		}
		if exportCode == builderNoExit {
			return
		}
		_ = fw.WriteFrame(proto.ExecExit, proto.ExecStatus(exportCode))
	case helperipc.OpStop:
		d.mu.Lock()
		d.stopReqs = append(d.stopReqs, req)
		if d.running != nil && d.running.Name == req.Name && req.ExpectedInstance == d.running.Instance {
			d.running = nil
		}
		d.mu.Unlock()
		reply(helperipc.Response{})
	case helperipc.OpVaultRemove:
		d.mu.Lock()
		d.vaultRmReqs = append(d.vaultRmReqs, req)
		errMsg := d.vaultRmErr
		d.mu.Unlock()
		reply(helperipc.Response{Error: errMsg})
	default:
		reply(helperipc.Response{Error: "unexpected op " + req.Op})
	}
}

func TestBuilderScriptsSyntaxAndSize(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("sh not found")
	}
	for name, script := range map[string]string{
		"prepare": builderPrepareScript,
		"export":  builderExportScript,
	} {
		cmd := exec.Command(sh, "-n")
		cmd.Stdin = strings.NewReader(script)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%s script syntax error: %v\n%s", name, err, out)
		}
	}
	// Verify maximum-size portable package list (256 names, <= 4096 bytes) fits within proto.MaxExecArgBytes.
	var pkgs []string
	for i := 0; i < 256; i++ {
		pkgs = append(pkgs, fmt.Sprintf("pkg-%03d-name", i))
	}
	r := &imagebuild.Resolved{
		Spec: imagebuild.Spec{
			Name:      "big",
			Release:   "trixie",
			Snapshot:  "20261227T000000Z",
			Packages:  pkgs,
			LoginHome: "/scratch",
		},
		BuilderSource: "https://snapshot.debian.org/archive/debian/20261227T000000Z/",
	}
	req, err := builderPrepareRequest(r)
	if err != nil {
		t.Fatalf("max-size portable package list rejected: %v", err)
	}
	if !strings.Contains(strings.Join(req.Env, ","), "SOURCE_DATE_EPOCH=1798329600") {
		t.Fatalf("missing SOURCE_DATE_EPOCH in env: %v", req.Env)
	}
}

// With a mirror given, mmdebstrap does not add the suites with updates.
func TestBuilderPrepareUsesSecurityUpdates(t *testing.T) {
	bin, work := t.TempDir(), filepath.Join(t.TempDir(), "work")
	args := filepath.Join(bin, "args")
	fake := "#!/bin/sh\nprintf '%s\\n' \"$@\" > '" + args + "'\nexit 7\n"
	if err := os.WriteFile(filepath.Join(bin, "mmdebstrap"), []byte(fake), 0o755); err != nil {
		t.Fatal(err)
	}
	const main, security = "https://a.example/debian/", "https://a.example/debian-security/"
	for name, c := range map[string]struct {
		security string
		want     []string
	}{
		"stable release": {security, []string{
			"deb " + main + " trixie main", "deb " + main + " trixie-updates main", "deb " + security + " trixie-security main"}},
		"no updates": {"", []string{"deb " + main + " trixie main"}},
	} {
		t.Run(name, func(t *testing.T) {
			r := testBuilderResolved(t)
			r.BuilderSource, r.BuilderSecuritySource = main, c.security
			req, err := builderPrepareRequest(r)
			if err != nil {
				t.Fatal(err)
			}
			argv := slices.Clone(req.Argv)
			argv[3] = strings.ReplaceAll(argv[3], "/var/tmp/scuro-build", work)
			cmd := exec.Command(argv[0], argv[1:]...)
			cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"))
			out, err := cmd.CombinedOutput()
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.ExitCode() != 7 {
				t.Fatalf("prepare script: %v\n%s", err, out)
			}
			data, err := os.ReadFile(args)
			if err != nil {
				t.Fatal(err)
			}
			got := strings.Split(strings.TrimSpace(string(data)), "\n")
			want := append([]string{"trixie", filepath.Join(work, "rootfs")}, c.want...)
			if len(got) < len(want) || !slices.Equal(got[len(got)-len(want):], want) {
				t.Fatalf("mmdebstrap ran with %q, want it to end with %q", got, want)
			}
		})
	}
}

// Two builds of one recipe give the same image, so it must not have the name of the
// builder VM.
func TestBuilderPrepareLeavesNoHostname(t *testing.T) {
	bin, work := t.TempDir(), filepath.Join(t.TempDir(), "work")
	root := filepath.Join(work, "rootfs")
	for name, text := range map[string]string{
		"chown": `exit 0`,
		"mmdebstrap": `mkdir -p '` + root + `/etc' '` + root + `/usr/lib'
touch '` + root + `/etc/passwd' '` + root + `/etc/group'
echo scuro-builder-1a2b3c > '` + root + `/etc/hostname'`,
	} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+text+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	req, err := builderPrepareRequest(testBuilderResolved(t))
	if err != nil {
		t.Fatal(err)
	}
	argv := slices.Clone(req.Argv)
	argv[3] = strings.ReplaceAll(argv[3], "/var/tmp/scuro-build", work)
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("prepare script: %v\n%s", err, out)
	}
	if passwd, err := os.ReadFile(filepath.Join(root, "etc/passwd")); err != nil || !strings.Contains(string(passwd), "scuro:x:1000:1000:") {
		t.Errorf("the user of the workload: %q, %v", passwd, err)
	}
	if name, err := os.ReadFile(filepath.Join(root, "etc/hostname")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the image has the hostname %q, %v", name, err)
	}
}

// For programs of another processor, the builder gets the translator from the same
// archive, and the image gets only the program that it needs.
func TestBuilderPrepareTranslates(t *testing.T) {
	bin, work, kernel := t.TempDir(), filepath.Join(t.TempDir(), "work"), t.TempDir()
	log, register := filepath.Join(bin, "log"), filepath.Join(kernel, "register")
	pack := filepath.Join(bin, "pack")
	for name, text := range map[string]string{
		"mount":      `exit 1`,
		"mmdebstrap": `printf '%s\n' "$@" > '` + log + `.mm'`,
		"apt-get":    `echo "$@" >> '` + log + `.apt'; case "$*" in *download*) touch qemu-user_1_amd64.deb ;; esac`,
		"dpkg-deb":   `cd '` + pack + `' && tar -cf - ./usr`,
	} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+text+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	os.MkdirAll(filepath.Join(pack, "usr/bin"), 0o755)
	for _, name := range []string{"qemu-aarch64", "qemu-arm"} {
		os.WriteFile(filepath.Join(pack, "usr/bin", name), []byte(name), 0o755)
	}
	r := testBuilderResolved(t)
	r.Spec.Architecture = "arm64"
	r.BuilderSource, r.BuilderSecuritySource = "https://a.example/debian/", "https://a.example/debian-security/"
	req, err := builderPrepareRequest(r)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(req.Env, translation.Env) {
		t.Errorf("environment of the builder: %q", req.Env)
	}
	argv := slices.Clone(req.Argv)
	argv[3] = strings.NewReplacer("/var/tmp/scuro-build", work, "/proc/sys/fs/binfmt_misc", kernel).Replace(argv[3])
	run := func() (int, string) {
		cmd := exec.Command(argv[0], argv[1:]...)
		cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"))
		out, err := cmd.CombinedOutput()
		var exit *exec.ExitError
		if err != nil && !errors.As(err, &exit) {
			t.Fatal(err)
		}
		return cmd.ProcessState.ExitCode(), string(out)
	}
	if code, out := run(); code != builderExitTranslator {
		t.Fatalf("a kernel without the option: %d %s", code, out)
	}
	os.WriteFile(register, nil, 0o600)
	// It stops after mmdebstrap, which makes no root here.
	if code, out := run(); code == 0 || code == builderExitTranslator || !strings.Contains(out, "etc/passwd") {
		t.Fatalf("prepare script: %d %s", code, out)
	}
	read := func(path string) string {
		t.Helper()
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	translator := filepath.Join(work, "translator/usr/bin/qemu-aarch64")
	if got, want := read(register), translation.Registration+translator+translation.Flags; got != want {
		t.Errorf("registered %q, want %q", got, want)
	}
	if read(translator) != "qemu-aarch64" {
		t.Error("another translator")
	}
	if _, err := os.Stat(filepath.Join(work, "translator/usr/bin/qemu-arm")); err == nil {
		t.Error("the builder unpacked more than the translator")
	}
	if got := read(filepath.Join(work, "translator/sources.list")); got != "deb [arch=amd64] https://a.example/debian/ trixie main\n"+
		"deb [arch=amd64] https://a.example/debian/ trixie-updates main\ndeb [arch=amd64] https://a.example/debian-security/ trixie-security main\n" {
		t.Errorf("archives of the translator:\n%s", got)
	}
	if apt := read(log + ".apt"); strings.Contains(apt, "install") || !strings.Contains(apt, "download qemu-user") {
		t.Errorf("apt-get ran with\n%s", apt)
	}
	lines := strings.Split(read(log+".mm"), "\n")
	for _, want := range []string{"--architectures=arm64,amd64", "--include=qemu-user:amd64", "--dpkgopt=path-exclude=/usr/bin/qemu-*", "--dpkgopt=path-include=/usr/bin/qemu-aarch64"} {
		if !slices.Contains(lines, want) {
			t.Errorf("mmdebstrap ran without %s: %q", want, lines)
		}
	}
}

func TestBuilderGuestOutputPrefix(t *testing.T) {
	var buf bytes.Buffer
	w, flush := builderGuestOutput(&buf)
	for _, chunk := range []string{"hel", "lo\n\nworld", " line"} {
		if _, err := io.WriteString(w, chunk); err != nil {
			t.Fatalf("Write(%q): %v", chunk, err)
		}
	}
	flush()
	want := "    [vm] hello\n\n    [vm] world line\n"
	if buf.String() != want {
		t.Fatalf("prefixed output = %q, want %q", buf.String(), want)
	}
}

func testBuilderResolved(t *testing.T) *imagebuild.Resolved {
	t.Helper()
	return &imagebuild.Resolved{
		Spec: imagebuild.Spec{
			Name:      "workbench",
			Kernel:    "cpu",
			Release:   "trixie",
			Snapshot:  "20261227T000000Z",
			Packages:  []string{"ca-certificates", "curl", "git"},
			Workload:  "images/workbench/workload.json",
			LoginHome: "/scratch",
		},
		BuilderSource:   "https://snapshot.debian.org/archive/debian/20261227T000000Z/",
		BuilderWorkload: &workload.File{Argv: []string{"/usr/bin/sleep", "infinity"}, UID: 1000, GID: 1000, Dir: "/scratch"},
		Kernel:          "/var/lib/scuro/kernels/cpu/vmlinuz",
	}
}

func testBuilderOps(t *testing.T, stateDir string, onAssemble func(context.Context, imagebuild.Builder, *imagebuild.Resolved, roottar.Export) (string, error)) builderOps {
	t.Helper()
	binDir := t.TempDir()
	agentPath := filepath.Join(binDir, "scuro-agent")
	helperPath := filepath.Join(binDir, "scuro-helper")
	return builderOps{
		lookPath:        func(name string) (string, error) { return "/usr/bin/" + name, nil },
		installedAgent:  func() (string, error) { return agentPath, nil },
		installedHelper: func() (string, error) { return helperPath, nil },
		stateDir:        func() (string, error) { return stateDir, nil },
		checkAgent:      func(string) error { return nil },
		checkSigner:     func(string, string) error { return nil },
		waitLimit:       5 * time.Second,
		prepareTimeout:  10 * time.Second,
		exportTimeout:   10 * time.Second,
		assemble:        onAssemble,
	}
}

func TestBuilderBuildEndToEnd(t *testing.T) {
	fixture := builderTarFixture(t)
	for _, install := range []bool{true, false} {
		name := "install"
		if !install {
			name = "no-install"
		}
		t.Run(name, func(t *testing.T) {
			d := &fakeBuilderDaemon{
				images:     []helperipc.ImageInfo{{Name: "base", Manifest: "sha256:base"}, {Name: "debian", Tier: "native", Release: 8, MinRelease: 7, Manifest: "sha256:debian"}},
				exportData: fixture,
			}
			startFakeBuilderDaemon(t, d)

			stateDir := t.TempDir()
			var candDir string
			var capturedRoot, capturedAgent, capturedHelper string
			ops := testBuilderOps(t, stateDir, func(ctx context.Context, b imagebuild.Builder, r *imagebuild.Resolved, export roottar.Export) (string, error) {
				capturedRoot, capturedAgent, capturedHelper = b.Root, b.Agent, b.Helper
				a, err := roottar.Prepare(ctx, t.TempDir(), export, roottar.Controls{
					Agent:    []byte("host-agent"),
					Workload: []byte(`{"argv":["/usr/bin/sleep","infinity"],"uid":1000,"gid":1000}`),
				}, roottar.DefaultLimits())
				if err != nil {
					return "", err
				}
				defer a.Close()
				if len(a.Inventory()) == 0 {
					return "", errors.New("expected non-empty package inventory")
				}
				candDir, err = os.MkdirTemp(stateDir, ".candidate-")
				return candDir, err
			})

			var stdout, stderr bytes.Buffer
			b := newImageBuilder("/usr/share/scuro", filepath.Join(t.TempDir(), "k"), &stdout, &stderr)
			b.Install = install
			if err := runBuilderBuildWith(b, testBuilderResolved(t), "/tmp/key", true, &stdout, &stderr, ops); err != nil {
				t.Fatalf("runBuilderBuildWith: %v\nstdout:\n%s\nstderr:\n%s", err, stdout.String(), stderr.String())
			}

			// Verify builder VM start contract.
			if !strings.HasPrefix(d.startedPol.Name, "scuro-builder-") || !d.startReq.Forget || d.startReq.ReuseVault || d.startReq.Image != "debian" {
				t.Fatalf("unexpected start request: req=%+v pol=%+v", d.startReq, d.startedPol)
			}
			// A vault can still need release 7: only the checked build may
			// start, and its start does not refuse the older one afterwards.
			if !d.startReq.KeepMinRelease || d.startReq.ExpectedManifest != "sha256:debian" {
				t.Fatalf("the builder would raise the oldest release, or start another build: %+v", d.startReq)
			}
			if d.startedPol.Boot.TPM != policy.TPMRequired || d.startedPol.Network.SecureChannel != policy.SecureRequired ||
				!d.startedPol.Network.HostExec || len(d.startedPol.Network.Egress) != 2 || d.startedPol.GPU.Mode != "none" {
				t.Fatalf("builder policy weakened: %+v", d.startedPol)
			}
			if capturedRoot != stateDir || !filepath.IsAbs(capturedAgent) || (install && !filepath.IsAbs(capturedHelper)) {
				t.Fatalf("wrong builder paths: root=%q agent=%q helper=%q", capturedRoot, capturedAgent, capturedHelper)
			}

			// Verify cleanup ran with exact ExpectedInstance and ExpectedVaultID.
			if len(d.stopReqs) != 1 || d.stopReqs[0].ExpectedInstance != "BLDRUNAAAAAAAAAAAAAAAAAAAA" {
				t.Fatalf("expected instance-bound stop, got %+v", d.stopReqs)
			}
			if len(d.vaultRmReqs) != 1 || d.vaultRmReqs[0].ExpectedVaultID != "BLDVAULTAAAAAAAAAAAAAAAAAA" {
				t.Fatalf("expected vault-id-bound removal, got %+v", d.vaultRmReqs)
			}
			// Verify candidate dir cleanup matches install mode.
			_, statErr := os.Stat(candDir)
			if install && !os.IsNotExist(statErr) {
				t.Fatalf("candidate dir should be removed after install, stat=%v", statErr)
			}
			if !install && statErr != nil {
				t.Fatalf("candidate dir should be kept with -no-install, stat=%v", statErr)
			}
		})
	}
}

func TestBuilderPreflightBlocksBeforeVMStart(t *testing.T) {
	t.Run("missing tool", func(t *testing.T) {
		d := &fakeBuilderDaemon{images: []helperipc.ImageInfo{{Name: "debian"}}}
		startFakeBuilderDaemon(t, d)
		ops := testBuilderOps(t, t.TempDir(), nil)
		ops.lookPath = func(name string) (string, error) {
			if name == "mkfs.erofs" {
				return "", exec.ErrNotFound
			}
			return "/usr/bin/" + name, nil
		}
		var out, errs bytes.Buffer
		b := newImageBuilder("/usr/share/scuro", "/tmp/key", &out, &errs)
		err := runBuilderBuildWith(b, testBuilderResolved(t), "/tmp/key", true, &out, &errs, ops)
		if err == nil || !strings.Contains(err.Error(), "mkfs.erofs") {
			t.Fatalf("expected missing tool error, got %v", err)
		}
		if d.startedPol != nil {
			t.Fatal("VM started despite missing host tool")
		}
	})

	t.Run("untrusted signer blocks install", func(t *testing.T) {
		d := &fakeBuilderDaemon{images: []helperipc.ImageInfo{{Name: "debian"}}}
		startFakeBuilderDaemon(t, d)
		ops := testBuilderOps(t, t.TempDir(), nil)
		ops.checkSigner = func(string, string) error { return errors.New("signing key is not trusted") }
		var out, errs bytes.Buffer
		b := newImageBuilder("/usr/share/scuro", "/tmp/key", &out, &errs)
		b.Install = true
		err := runBuilderBuildWith(b, testBuilderResolved(t), "/tmp/key", true, &out, &errs, ops)
		if err == nil || !strings.Contains(err.Error(), "not trusted") {
			t.Fatalf("expected untrusted signer error, got %v", err)
		}
		if d.startedPol != nil {
			t.Fatal("VM started despite untrusted signing key")
		}
	})

	t.Run("missing debian base image", func(t *testing.T) {
		d := &fakeBuilderDaemon{images: []helperipc.ImageInfo{{Name: "other"}}}
		startFakeBuilderDaemon(t, d)
		ops := testBuilderOps(t, t.TempDir(), nil)
		var out, errs bytes.Buffer
		b := newImageBuilder("/usr/share/scuro", "/tmp/key", &out, &errs)
		err := runBuilderBuildWith(b, testBuilderResolved(t), "/tmp/key", true, &out, &errs, ops)
		if err == nil || !strings.Contains(err.Error(), "installed debian image") {
			t.Fatalf("expected missing debian image error, got %v", err)
		}
		if d.startedPol != nil {
			t.Fatal("VM started despite missing debian image")
		}
	})

	t.Run("mismatched guest agent", func(t *testing.T) {
		d := &fakeBuilderDaemon{images: []helperipc.ImageInfo{{Name: "debian"}}}
		startFakeBuilderDaemon(t, d)
		ops := testBuilderOps(t, t.TempDir(), nil)
		ops.checkAgent = func(string) error { return errors.New("agent mismatch") }
		var out, errs bytes.Buffer
		b := newImageBuilder("/usr/share/scuro", "/tmp/key", &out, &errs)
		err := runBuilderBuildWith(b, testBuilderResolved(t), "/tmp/key", true, &out, &errs, ops)
		if err == nil || !strings.Contains(err.Error(), "agent mismatch") {
			t.Fatalf("expected agent mismatch error, got %v", err)
		}
		if d.startedPol != nil {
			t.Fatal("VM started despite mismatched guest agent")
		}
	})
}

func TestBuilderFailureModesAndCleanup(t *testing.T) {
	fixture := builderTarFixture(t)

	for _, tc := range []struct {
		name         string
		prepareCode  int32
		exportCode   int32
		vaultRmErr   string
		wantErr      string
		wantAssemble bool
		wantHint     string
	}{
		{name: "prepare failed", prepareCode: 1, wantErr: "builder prepare exited with status 1", wantAssemble: false},
		{name: "prepare lost", prepareCode: builderNoExit, wantErr: "builder prepare: the connection to the builder VM closed before its work was done. No image was made"},
		{name: "export lost", exportCode: builderNoExit, wantErr: "the connection to the builder VM closed before its work was done", wantAssemble: true},
		{name: "producer failed", exportCode: builderExitProducer, wantErr: "root producer: guest tar failed", wantAssemble: true},
		{name: "unexpected export exit", exportCode: 99, wantErr: "root producer: guest export exited with status 99", wantAssemble: true},
		{name: "vault cleanup failed", exportCode: 0, vaultRmErr: "busy", wantErr: "cannot remove the vault", wantAssemble: true, wantHint: "scuro vault rm -id BLDVAULTAAAAAAAAAAAAAAAAAA"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := &fakeBuilderDaemon{
				images:      []helperipc.ImageInfo{{Name: "debian"}},
				prepareCode: tc.prepareCode,
				exportData:  fixture,
				exportCode:  tc.exportCode,
				vaultRmErr:  tc.vaultRmErr,
			}
			startFakeBuilderDaemon(t, d)

			assembled := false
			stateDir := t.TempDir()
			ops := testBuilderOps(t, stateDir, func(ctx context.Context, b imagebuild.Builder, r *imagebuild.Resolved, export roottar.Export) (string, error) {
				assembled = true
				a, err := roottar.Prepare(ctx, t.TempDir(), export, roottar.Controls{
					Agent:    []byte("host-agent"),
					Workload: []byte(`{"argv":["/usr/bin/sleep","infinity"],"uid":1000,"gid":1000}`),
				}, roottar.DefaultLimits())
				if err != nil {
					return "", err
				}
				a.Close()
				return os.MkdirTemp(stateDir, ".candidate-")
			})

			var out, errs bytes.Buffer
			b := newImageBuilder("/usr/share/scuro", "/tmp/key", &out, &errs)
			err := runBuilderBuildWith(b, testBuilderResolved(t), "/tmp/key", true, &out, &errs, ops)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("got err=%v, want substring %q", err, tc.wantErr)
			}
			if assembled != tc.wantAssemble {
				t.Fatalf("assembled=%v, want %v", assembled, tc.wantAssemble)
			}
			if len(d.stopReqs) != 1 || len(d.vaultRmReqs) != 1 {
				t.Fatalf("expected VM stop and vault removal on failure: stops=%d vaultRm=%d", len(d.stopReqs), len(d.vaultRmReqs))
			}
			if tc.wantHint != "" && !strings.Contains(errs.String(), tc.wantHint) {
				t.Fatalf("missing recovery hint %q in stderr:\n%s", tc.wantHint, errs.String())
			}
		})
	}

	t.Run("interrupted cleans up VM and vault", func(t *testing.T) {
		sigCh := make(chan os.Signal, 1)
		oldInt := tryInterrupts
		tryInterrupts = func() (<-chan os.Signal, func()) { return sigCh, func() {} }
		t.Cleanup(func() { tryInterrupts = oldInt })

		d := &fakeBuilderDaemon{
			images:       []helperipc.ImageInfo{{Name: "debian"}},
			prepareBlock: make(chan struct{}),
			prepareHit:   make(chan struct{}),
		}
		startFakeBuilderDaemon(t, d)

		go func() {
			<-d.prepareHit
			sigCh <- syscall.SIGINT
		}()

		var out, errs bytes.Buffer
		b := newImageBuilder("/usr/share/scuro", "/tmp/key", &out, &errs)
		ops := testBuilderOps(t, t.TempDir(), func(context.Context, imagebuild.Builder, *imagebuild.Resolved, roottar.Export) (string, error) {
			t.Error("assemble should not run after interrupt")
			return "", nil
		})
		err := runBuilderBuildWith(b, testBuilderResolved(t), "/tmp/key", true, &out, &errs, ops)
		if err == nil || !strings.Contains(err.Error(), "interrupted") {
			t.Fatalf("expected interrupted error, got %v", err)
		}
		if len(d.stopReqs) != 1 || len(d.vaultRmReqs) != 1 {
			t.Fatalf("expected VM stop and vault removal after SIGINT: stops=%d vaultRm=%d", len(d.stopReqs), len(d.vaultRmReqs))
		}
	})
}
