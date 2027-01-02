package cli

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"scuro/internal/app"
	"scuro/internal/helper"
	"scuro/internal/helperipc"
	"scuro/internal/imagebuild"
	"scuro/internal/proto"
	"scuro/internal/roottar"
	"scuro/internal/term"
	"scuro/internal/translation"
)

const (
	builderWaitLimit      = tryWaitLimit
	builderPrepareTimeout = 30 * time.Minute
	builderExportTimeout  = 30 * time.Minute

	// Exit code reported by builderExportScript when guest tar fails.
	builderExitProducer = 41
	// Exit code of builderPrepareScript when the kernel of the builder VM cannot run
	// programs for another processor.
	builderExitTranslator = 42
)

const builderPrepareScript = `set -eu
release="$1"
source_url="$2"
packages="$3"
login_home="$4"
security_url="$5"
programs="$6"
translator="$7"
registration="$8"
flags="$9"
binfmt=/proc/sys/fs/binfmt_misc
if [ -n "$programs" ] && [ ! -e "$binfmt/register" ]; then
	mount -t binfmt_misc binfmt_misc "$binfmt" || exit 42
fi
export DEBIAN_FRONTEND=noninteractive
export LC_ALL=C.UTF-8
if ! command -v mmdebstrap >/dev/null 2>&1; then
	apt-get update -q -o Acquire::Languages=none -o Acquire::Retries=5
	apt-get install -y -o DPkg::Lock::Timeout=60 -o Acquire::Languages=none -o Acquire::Retries=5 -o Dpkg::Options::=--force-unsafe-io --no-install-recommends mmdebstrap arch-test debian-archive-keyring ca-certificates
fi
work=/var/tmp/scuro-build
root="$work/rootfs"
rm -rf "$work"
mkdir -m 0755 -p "$work"
set -- \
	--mode=root \
	--variant=minbase \
	--components=main \
	--include="$packages" \
	--aptopt='Acquire::http::Proxy "http://127.0.0.1:3128"' \
	--aptopt='Acquire::https::Proxy "http://127.0.0.1:3128"' \
	--aptopt='Acquire::Check-Valid-Until "false"' \
	--aptopt='Acquire::Retries "5"' \
	--aptopt='Acquire::Languages "none"' \
	--aptopt='Apt::Install-Recommends "false"' \
	--dpkgopt='force-unsafe-io' \
	--dpkgopt='path-exclude=/usr/share/doc/*' \
	--dpkgopt='path-exclude=/usr/share/man/*' \
	--dpkgopt='path-exclude=/usr/share/info/*' \
	--dpkgopt='path-exclude=/usr/share/locale/*' \
	--dpkgopt='path-include=/usr/share/doc/*/copyright'
if [ -r /run/scuro-ca/ca-bundle.pem ]; then
	set -- "$@" --aptopt='Acquire::https::CAInfo "/run/scuro-ca/ca-bundle.pem"'
fi
# Programs for another processor need a translator, here and in the image. Both come
# from the archive of the image. Debian has the translators for all processors in one
# package, so the image gets only the one that it needs.
if [ -n "$programs" ]; then
	from="$work/translator"
	mkdir -p "$from/state/lists/partial" "$from/cache/archives/partial"
	echo "deb [arch=amd64] $source_url $release main" > "$from/sources.list"
	if [ -n "$security_url" ]; then
		echo "deb [arch=amd64] $source_url $release-updates main" >> "$from/sources.list"
		echo "deb [arch=amd64] $security_url $release-security main" >> "$from/sources.list"
	fi
	translator_apt() {
		apt-get -q -o Dir::Etc::SourceList="$from/sources.list" -o Dir::Etc::SourceParts=/dev/null -o Dir::State="$from/state" \
			-o Dir::State::status=/var/lib/dpkg/status -o Dir::Cache="$from/cache" -o APT::Sandbox::User=root \
			-o Acquire::Check-Valid-Until=false -o Acquire::Languages=none -o Acquire::Retries=5 "$@"
	}
	translator_apt update
	(cd "$from" && translator_apt download qemu-user)
	dpkg-deb --fsys-tarfile "$from"/qemu-user_*.deb | tar -C "$from" -xf - "./usr/bin/$translator"
	rm "$from"/qemu-user_*.deb
	printf '%s' "$registration$from/usr/bin/$translator$flags" > "$binfmt/register"
	set -- "$@" --architectures="$programs,amd64" --include=qemu-user:amd64 \
		--dpkgopt='path-exclude=/usr/bin/qemu-*' --dpkgopt="path-include=/usr/bin/$translator" \
		--dpkgopt='path-exclude=/usr/libexec/qemu-binfmt/*' --dpkgopt='path-exclude=/usr/share/qemu/*'
fi
# With a mirror given, mmdebstrap adds no suites of its own. Name the ones that
# hold the updates of the release, as a source build does.
set -- "$@" "$release" "$root" "deb $source_url $release main"
if [ -n "$security_url" ]; then
	set -- "$@" "deb $source_url $release-updates main" "deb $security_url $release-security main"
fi
mmdebstrap "$@"
if ! grep -q '^scuro:' "$root/etc/passwd"; then
	home=/tmp
	shell=/usr/sbin/nologin
	if [ -n "$login_home" ]; then
		home="$login_home"
		shell=/bin/bash
	fi
	printf 'scuro:x:1000:1000::%s:%s\n' "$home" "$shell" >> "$root/etc/passwd"
	if ! grep -q '^scuro:' "$root/etc/group"; then
		printf 'scuro:x:1000:\n' >> "$root/etc/group"
	fi
fi
find "$root" ! -type l -perm /6000 -exec chmod a-s {} +
find "$root" \( -type b -o -type c -o -type p -o -type s \) -delete
rm -rf "$root/usr/lib/scuro/agent" "$root/etc/scuro/workload.json" "$root/usr/lib/scuro/inventory.json"
# mmdebstrap copies the hostname of the builder VM, which is another one in each build.
rm -f "$root/etc/hostname"
rm -rf "$root/var/cache/apt" "$root/var/lib/apt/lists" "$root/var/lib/dpkg/info" "$root/var/lib/dpkg/updates" "$root/var/lib/dpkg/triggers" "$root/var/lib/dpkg/alternatives" "$root/var/lib/dpkg/status-old" "$root/var/lib/dpkg/available"
chown 0:0 "$root" "$root/etc" "$root/usr" "$root/usr/lib"
chmod 0755 "$root" "$root/etc" "$root/usr" "$root/usr/lib"
`

const builderExportScript = `set -u
root=/var/tmp/scuro-build/rootfs
tar --format=pax --numeric-owner --one-file-system \
	--no-xattrs --no-acls --no-selinux \
	-C "$root" -cf - .
if [ "$?" -ne 0 ]; then
	exit 41
fi
exit 0
`

type builderOps struct {
	lookPath        func(string) (string, error)
	installedAgent  func() (string, error)
	installedHelper func() (string, error)
	stateDir        func() (string, error)
	checkAgent      func(string) error
	checkSigner     func(path, image string) error
	waitLimit       time.Duration
	prepareTimeout  time.Duration
	exportTimeout   time.Duration
	assemble        func(ctx context.Context, b imagebuild.Builder, r *imagebuild.Resolved, export roottar.Export) (string, error)
}

func defaultBuilderOps() builderOps {
	return builderOps{
		lookPath:        exec.LookPath,
		installedAgent:  installedGuestAgent,
		installedHelper: installedHelper,
		stateDir:        userStateDir,
		checkAgent:      imagebuild.CheckGuestAgent,
		checkSigner:     checkBuilderSigner,
		waitLimit:       builderWaitLimit,
		prepareTimeout:  builderPrepareTimeout,
		exportTimeout:   builderExportTimeout,
		assemble: func(ctx context.Context, b imagebuild.Builder, r *imagebuild.Resolved, export roottar.Export) (string, error) {
			return b.AssembleExport(ctx, r, export)
		},
	}
}

// builderName returns a unique disposable VM name for one builder job.
func builderName() string {
	var b [3]byte
	rand.Read(b[:])
	return "scuro-builder-" + hex.EncodeToString(b[:])
}

func builderPrepareRequest(r *imagebuild.Resolved) (*proto.ExecRequest, error) {
	if r == nil || r.BuilderSource == "" || r.Spec.Release == "" || len(r.Spec.Packages) == 0 {
		return nil, errors.New("incomplete portable builder specification")
	}
	var env []string
	if t, err := time.Parse("20060102T150405Z", r.Spec.Snapshot); err == nil {
		env = append(env, "SOURCE_DATE_EPOCH="+strconv.FormatInt(t.Unix(), 10))
	}
	translate := []string{"", "", "", ""}
	if programs := r.Spec.Programs(); programs != "" {
		translate = []string{programs, translation.Program, translation.Registration, translation.Flags}
		env = append(env, translation.Env)
	}
	req := &proto.ExecRequest{
		Kind: proto.ExecRun,
		Argv: append([]string{
			"/bin/sh", "-eu", "-c", builderPrepareScript, "scuro-builder",
			r.Spec.Release, r.BuilderSource, strings.Join(r.Spec.Packages, ","), r.Spec.LoginHome,
			r.BuilderSecuritySource,
		}, translate...),
		Env: env,
	}
	if err := req.Validate(); err != nil {
		return nil, fmt.Errorf("builder prepare request: %w", err)
	}
	return req, nil
}

func builderExportRequest() *proto.ExecRequest {
	return &proto.ExecRequest{
		Kind: proto.ExecRun,
		Argv: []string{"/bin/sh", "-u", "-c", builderExportScript, "scuro-builder-export"},
	}
}

// checkBuilderSigner verifies before booting a builder VM that the signing key
// exists and is trusted by the host for image.
func checkBuilderSigner(path, image string) error {
	priv, err := loadSigningKey(path)
	if err != nil {
		return fmt.Errorf("cannot use image signing key %s: %w. Run scuro image key-status -name %s to set up a trusted key", path, err, image)
	}
	defer priv.Destroy()
	keys, err := helper.LoadTrustedKeys(helperipc.DefaultImageKeysDir, true)
	if err != nil {
		return err
	}
	if trustedForImage(priv, keys, image) {
		return nil
	}
	id := priv.Public().ID
	return fmt.Errorf("signing key %s is not trusted for image %s. Run scuro image key-status -name %s or scuro image trust-local -scope %s", id, image, image, image)
}

func checkBuilderTools(lookPath func(string) (string, error), install, needSourceBuild bool) error {
	tools := []string{"mkfs.erofs", "veritysetup"}
	if install {
		tools = append(tools, "sudo")
	}
	if needSourceBuild {
		tools = append(tools, "make", "go")
	}
	for _, tool := range tools {
		if _, err := lookPath(tool); err != nil {
			return fmt.Errorf("%s not found. Install it first (see scuro help guide getting-started)", tool)
		}
	}
	return nil
}

// checkBuilderBaseImage returns the manifest of the installed debian image that
// the builder VM starts.
func checkBuilderBaseImage() (string, error) {
	resp, err := app.DaemonCall(helperipc.Request{Op: helperipc.OpImages})
	if err != nil {
		return "", fmt.Errorf("cannot contact the Scuro service: %w. Is the service running?", err)
	}
	if resp.Error != "" {
		return "", fmt.Errorf("cannot list installed images: %s", term.WithoutComponent(resp.Error))
	}
	for _, img := range resp.Images {
		if img.Name != "debian" {
			continue
		}
		if img.Error != "" {
			return "", fmt.Errorf("the installed debian image cannot be used by the isolated builder: %s", img.Error)
		}
		return img.Manifest, nil
	}
	return "", errors.New("the isolated builder needs the installed debian image (run scuro image ls to check)")
}

// runBuilderBuild builds a portable native workload inside a fresh, disposable
// Debian VM and assembles, signs and optionally installs it on the host.
var runBuilderBuild = func(b *imagebuild.Builder, r *imagebuild.Resolved, keyPath string, packaged bool, stdout, stderr io.Writer) error {
	return runBuilderBuildWith(b, r, keyPath, packaged, stdout, stderr, defaultBuilderOps())
}

func runBuilderBuildWith(b *imagebuild.Builder, r *imagebuild.Resolved, keyPath string, packaged bool, stdout, stderr io.Writer, ops builderOps) error {
	if r == nil || r.BuilderSource == "" || r.BuilderWorkload == nil {
		return errors.New("expected a resolved portable builder specification")
	}
	needSourceBuild := !packaged && !imagebuild.PackagedRoot(b.Root)
	if err := checkBuilderTools(ops.lookPath, b.Install, needSourceBuild); err != nil {
		return err
	}

	var stageRoot, agentPath, helperPath string
	if packaged {
		var err error
		if agentPath, err = ops.installedAgent(); err != nil {
			return fmt.Errorf("the installed guest agent cannot be used: %w", err)
		}
		if b.Install {
			if helperPath, err = ops.installedHelper(); err != nil {
				return fmt.Errorf("the installed scuro-helper cannot be used: %w", err)
			}
			if !filepath.IsAbs(helperPath) {
				return fmt.Errorf("the installed scuro-helper path %s is not absolute", helperPath)
			}
		}
		if stageRoot, err = ops.stateDir(); err != nil {
			return err
		}
	} else {
		if err := b.PreparePrograms(); err != nil {
			return err
		}
		stageRoot = b.Root
		agentPath = filepath.Join(b.Root, "bin", "scuro-agent")
		helperPath = filepath.Join(b.Root, "bin", "scuro-helper")
	}
	if !filepath.IsAbs(stageRoot) || !filepath.IsAbs(agentPath) || b.Install && !filepath.IsAbs(helperPath) {
		return errors.New("the isolated builder needs absolute program and staging paths")
	}
	if err := ops.checkAgent(agentPath); err != nil {
		return fmt.Errorf("guest agent %s: %w", agentPath, err)
	}
	if b.Install {
		if err := ops.checkSigner(keyPath, r.Spec.Name); err != nil {
			return err
		}
	}
	prepReq, err := builderPrepareRequest(r)
	if err != nil {
		return err
	}
	base, err := checkBuilderBaseImage()
	if err != nil {
		return err
	}

	name := builderName()
	vmPol, err := imagebuild.BuilderVMPolicy(name)
	if err != nil {
		return err
	}
	policyText, err := app.MarshalPolicy(vmPol)
	if err != nil {
		return err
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
			stopSignals()
		case <-ctx.Done():
		}
	}()
	wasInterrupted := func() bool { mu.Lock(); defer mu.Unlock(); return interrupted }

	builderStep(b.Log, "[host] Starting isolated builder VM %s", name)
	builderNote(b.Log, "Base image: debian · network: package mirrors only · vault: deleted after the build")
	req := ChangeRun("", string(policyText), "debian", nil).Req
	// A build starts the newest debian image, but it does not count as its first
	// use: VMs whose vaults open only for the older build must still start.
	req.Forget, req.ExpectedManifest, req.KeepMinRelease = true, base, true
	resp, err := app.DaemonCall(req)
	if err != nil {
		return fmt.Errorf("cannot start builder VM %s: %w", name, err)
	}
	if resp.Error != "" {
		return fmt.Errorf("cannot start builder VM %s: %s", name, term.WithoutComponent(resp.Error))
	}
	if len(resp.VMs) != 1 || resp.VMs[0].Name != name || resp.VMs[0].Instance == "" {
		return errors.New("cannot confirm which builder VM was started. Check it with scuro ps before you remove anything")
	}
	job := &tryJob{
		name:     name,
		instance: resp.VMs[0].Instance,
		vaultID:  resp.VMs[0].VaultID,
		task:     "build",
		agent:    true,
		log:      stderr,
		ctx:      ctx,
	}

	var (
		cleanOnce sync.Once
		clean     tryCleanup
	)
	cleanup := func() {
		cleanOnce.Do(func() {
			cancel()
			builderStep(b.Log, "[host] Removing disposable builder VM %s", name)
			job.log = io.Discard
			clean = job.remove()
			if clean.Err == nil && job.vaultID == "" {
				clean.Vault = "unknown"
				clean.Err = fmt.Errorf("the vault of %s may stay. The start did not report its ID", name)
			}
		})
	}
	defer cleanup()

	runBuild := func() error {
		if err := job.ready(ops.waitLimit, true, false, false); err != nil {
			return err
		}
		if wasInterrupted() {
			return errors.New("build interrupted")
		}
		builderStep(b.Log, "[vm] Installing packages for %s (%s) inside %s", r.Spec.Name, r.Spec.Release, name)
		vmOut, flushOut := builderGuestOutput(stdout)
		vmErr, flushErr := builderGuestOutput(stderr)
		code, timedOut, err := builderExec(ctx, job, prepReq, vmOut, vmErr, ops.prepareTimeout)
		flushOut()
		flushErr()
		if wasInterrupted() {
			return errors.New("build interrupted")
		}
		if err != nil {
			return fmt.Errorf("builder prepare: %w", err)
		}
		if timedOut {
			return fmt.Errorf("builder prepare timed out after %s", ops.prepareTimeout)
		}
		if code == builderExitTranslator {
			return fmt.Errorf("the kernel of the image debian cannot run programs for %s. Build debian again with the newest kernel, or install the image of this Scuro", r.Spec.Architecture)
		}
		if code != 0 {
			return fmt.Errorf("builder prepare exited with status %d", code)
		}

		builderStep(b.Log, "[vm -> host] Streaming root filesystem from %s", name)
		exportBuilder := *b
		exportBuilder.Root = stageRoot
		exportBuilder.Agent = agentPath
		exportBuilder.Helper = helperPath
		if origStep := exportBuilder.Log.Step; origStep != nil {
			exportBuilder.Log.Step = func(format string, a ...any) {
				origStep("[host] "+format, a...)
			}
		}
		exportCtx, cancelExport := context.WithTimeout(ctx, ops.exportTimeout)
		defer cancelExport()
		dir, err := ops.assemble(exportCtx, exportBuilder, r, func(ectx context.Context, w io.Writer) (error, error) {
			return builderExportRoot(ectx, job, w, stderr, ops.exportTimeout)
		})
		if err != nil {
			if wasInterrupted() {
				return errors.New("build interrupted")
			}
			return err
		}
		if b.Install {
			_ = os.RemoveAll(dir)
		}
		return nil
	}

	buildErr := runBuild()
	cleanup()
	if clean.Err != nil {
		if hint := job.recovery(clean, "none", false); hint != "" {
			fmt.Fprintf(stderr, "    %s %s\n", term.Paint(stderr, term.AnsiDim, "Hint:"), hint)
		}
		if buildErr != nil {
			return fmt.Errorf("%w (cleanup: %v)", buildErr, clean.Err)
		}
		return clean.Err
	}
	if buildErr != nil {
		return buildErr
	}
	if wasInterrupted() {
		return errors.New("build interrupted")
	}
	return nil
}

func builderStep(l imagebuild.Logger, format string, a ...any) {
	if l.Step != nil {
		l.Step(format, a...)
	}
}

func builderNote(l imagebuild.Logger, format string, a ...any) {
	if l.Note != nil {
		l.Note(format, a...)
	}
}

// builderGuestOutput prefixes each line emitted by the disposable builder VM
// with "[vm]" after sanitizing terminal control sequences.
func builderGuestOutput(w io.Writer) (io.Writer, func()) {
	if w == nil {
		return io.Discard, func() {}
	}
	prefixed := &prefixedLineWriter{
		w:      w,
		prefix: []byte(term.Paint(w, term.AnsiDim, "    [vm] ")),
		atBOL:  true,
	}
	if term.IsTTY(w) {
		return newConsoleFilter(prefixed), prefixed.Flush
	}
	return prefixed, prefixed.Flush
}

type prefixedLineWriter struct {
	mu     sync.Mutex
	w      io.Writer
	prefix []byte
	atBOL  bool
}

func (p *prefixedLineWriter) Write(b []byte) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	total := len(b)
	for len(b) > 0 {
		nl := bytes.IndexByte(b, '\n')
		var chunk []byte
		hasNL := nl >= 0
		if hasNL {
			chunk = b[:nl+1]
			b = b[nl+1:]
		} else {
			chunk = b
			b = nil
		}
		if p.atBOL && !(hasNL && len(chunk) == 1) {
			if _, err := p.w.Write(p.prefix); err != nil {
				return 0, err
			}
		}
		if _, err := p.w.Write(chunk); err != nil {
			return 0, err
		}
		p.atBOL = hasNL
	}
	return total, nil
}

func (p *prefixedLineWriter) Flush() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.atBOL {
		_, _ = p.w.Write([]byte{'\n'})
		p.atBOL = true
	}
}

func builderExec(ctx context.Context, job *tryJob, req *proto.ExecRequest, stdout, stderr io.Writer, timeout time.Duration) (int, bool, error) {
	conn, err := dialExecInstance(app.DaemonSocket, job.name, req, job.instance)
	if err != nil {
		return 0, false, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	code, timedOut, err := runExecSession(conn, nil, stdout, stderr, timeout)
	if err != nil && ctx.Err() != nil {
		return 0, false, ctx.Err()
	}
	return exitStatus(code), timedOut, builderLost(err)
}

// builderLost says what a lost connection means for a build. The builder VM is gone
// after it, so nobody can check what the command did.
func builderLost(err error) error {
	if errors.Is(err, errExitLost) {
		return errors.New("the connection to the builder VM closed before its work was done. No image was made")
	}
	return err
}

func builderExportRoot(ctx context.Context, job *tryJob, w io.Writer, stderr io.Writer, timeout time.Duration) (producer, compressor error) {
	req := builderExportRequest()
	conn, err := dialExecInstance(app.DaemonSocket, job.name, req, job.instance)
	if err != nil {
		return err, nil
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	vmErr, flushErr := builderGuestOutput(stderr)
	code, timedOut, err := runExecSession(conn, nil, w, vmErr, timeout)
	flushErr()
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err(), nil
		}
		return builderLost(err), nil
	}
	if timedOut {
		return fmt.Errorf("guest export timed out after %s", timeout), nil
	}
	switch exitStatus(code) {
	case 0:
		return nil, nil
	case builderExitProducer:
		return errors.New("guest tar failed"), nil
	default:
		return fmt.Errorf("guest export exited with status %d", exitStatus(code)), nil
	}
}
