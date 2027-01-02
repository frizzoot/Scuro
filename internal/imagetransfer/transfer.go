// Package imagetransfer copies a signed native image from another Scuro host
// over SSH, using the local host's existing trust and the installed privileged
// publisher. It deliberately does not manage keys or VMs. `scuro image pull`
// is its command.
package imagetransfer

import (
	"archive/tar"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"scuro/internal/helper"
	"scuro/internal/helperipc"
	"scuro/internal/imagepublish"
	"scuro/internal/imagesig"
	"scuro/internal/trust"
)

var helperPath = helperipc.HostProgram("scuro-helper")

// sudoPath is a variable for tests only.
var sudoPath = "/usr/bin/sudo"

const (
	sshPath = "/usr/bin/ssh"
	// Bound transport padding and entries the tar reader might skip, too.
	// The publisher separately bounds each artifact. No image-sized allocation.
	maxTransfer = int64(65 << 30)
)

// authorize lets sudo ask for the password now, before a step that runs with
// sudo -n. sudo -v also asks a user whose commands need no password, when any
// rule of that user would need one. Such a user can have no password at all, as
// in a cloud image, so a command goes first.
func authorize(ctx context.Context) error {
	quiet := exec.CommandContext(ctx, sudoPath, "-n", "--", "/usr/bin/true")
	quiet.WaitDelay = 2 * time.Second
	if quiet.Run() == nil {
		return nil
	}
	ask := exec.CommandContext(ctx, sudoPath, "-v")
	ask.WaitDelay = 2 * time.Second
	ask.Stdin, ask.Stdout, ask.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := ask.Run(); err != nil {
		return fmt.Errorf("password check failed: %w", err)
	}
	return nil
}

func arguments(args []string) (remote, name string, err error) {
	if len(args) < 1 || len(args) > 2 {
		return "", "", errors.New("usage: scuro image pull USER@HOST [IMAGE]")
	}
	remote, name = args[0], "debian"
	if len(args) == 2 {
		name = args[1]
	}
	// Destination is one SSH operand, never an option, URI or shell fragment.
	// SSH configuration aliases and bracketed IPv6 addresses are allowed.
	if remote == "" || strings.HasPrefix(remote, "-") || len(remote) > 255 {
		return "", "", errors.New("invalid SSH destination")
	}
	for _, c := range remote {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("._-@[]:", c)) {
			return "", "", errors.New("invalid SSH destination. Use USER@HOST or an ssh config alias")
		}
	}
	if !helperipc.ValidImageName(name) || strings.HasPrefix(name, "-") {
		return "", "", fmt.Errorf("invalid image name %q", name)
	}
	return remote, name, nil
}

// Run transfers the image named by args (USER@HOST [IMAGE]; the image defaults
// to debian) into the local image directory. It prints progress lines to
// standard output and returns an error for anything that did not complete.
func Run(ctx context.Context, args []string) error {
	return transfer(ctx, args, false, false, nil)
}

// Update requires explicit review. It never approves a measured vault change.
func Update(ctx context.Context, args []string, dry bool, approve func() bool) error {
	if len(args) != 2 {
		return errors.New("usage: scuro image update [-dry-run | -y] USER@HOST IMAGE")
	}
	return transfer(ctx, args, true, dry, approve)
}

func transfer(ctx context.Context, args []string, update, dry bool, approve func() bool) error {
	publisher := helperPath
	remote, name, err := arguments(args)
	if err != nil {
		return err
	}
	if os.Geteuid() == 0 {
		return errors.New("run as the normal Scuro user, not root. Only publication uses sudo")
	}
	for _, path := range []string{sshPath, sudoPath, publisher} {
		if err := trust.CheckProgram(path, 0); err != nil {
			return fmt.Errorf("%s is not usable: %w", path, err)
		}
	}
	// This is an early check, not the concurrency guarantee. The root publisher
	// checks again under its exclusive image lock.
	if _, err := os.Lstat(filepath.Join(helperipc.DefaultImagesDir, name)); !update && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("image %s already exists or cannot be checked. Pull needs an unused name", name)
	}
	keys, err := helper.LoadTrustedKeys(helperipc.DefaultImageKeysDir, true)
	if err != nil {
		return fmt.Errorf("no usable signing keys here. Install the image signer's public key first (keys are never copied): %w", err)
	}
	var old *helper.Image
	if update {
		old, err = helper.LoadImage(helperipc.DefaultImagesDir, name, true, keys)
		if err != nil {
			return err
		}
		if old.Disk != nil {
			return errors.New("cannot update an imported disk")
		}
	}
	stage, err := os.MkdirTemp("", "scuro-remote-image-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)
	ctx, cancel := context.WithTimeout(ctx, 30*time.Minute)
	defer cancel()
	fmt.Printf("Copying %s from %s (30-minute limit)\n", name, remote)
	// Name is restricted above. No caller-controlled path, option or shell
	// syntax enters the remote shell. Never include the remote key directory.
	// Hold the source publisher's shared lock until tar exits, so replacement
	// or removal cannot take files away halfway through the transfer.
	ssh := sourceSSH(ctx, remote, name)
	if err := receive(ctx, ssh, stage, name, keys, maxTransfer); err != nil {
		return err
	}
	fmt.Println("Copied. Signature, signer scope and kernel verified")
	selection := []string{"-create-only"}
	if update {
		next, err := helper.LoadImage(stage, name, false, keys)
		if err != nil {
			return err
		}
		floor, err := helper.ReadMinRelease(helperipc.DefaultMinReleaseDir, name, true)
		if err != nil {
			return err
		}
		if next.Signer != old.Signer {
			return errors.New("publisher changed. Review trust separately before changing publishers")
		}
		if next.Release <= max(floor, old.Release) {
			return fmt.Errorf("release %d is not newer than installed/recorded release %d", next.Release, max(floor, old.Release))
		}
		fmt.Printf("Image %s   release %d -> %d\nPublisher SHA-256  %s\nInstalled  %s\nProposed   %s\n", name, old.Release, next.Release, next.Signer, old.ManifestDigest, next.ManifestDigest)
		fmt.Println("This host will then refuse older releases. Back up sealed vaults first. Each needs separate approval with scuro vault upgrade NAME before the next boot.")
		if dry {
			return nil
		}
		if approve == nil || !approve() {
			return errors.New("update cancelled. Nothing installed")
		}
		selection = []string{"-update-from", old.ManifestDigest, "-update-to", next.ManifestDigest, "-publisher", next.Signer}
	}
	fmt.Println("Publishing may require a password")
	// Keep sudo in the terminal's foreground group so its password prompt can
	// read /dev/tty. SSH alone uses an owned background process group.
	if err := authorize(ctx); err != nil {
		return err
	}
	pub := exec.CommandContext(ctx, sudoPath, append([]string{"-n", "--", publisher, "publish-image", "-name", name}, selection...)...)
	pub.WaitDelay = 2 * time.Second
	pub.Stdout, pub.Stderr = os.Stdout, os.Stderr
	if err := publish(pub, filepath.Join(stage, name)); err != nil {
		return fmt.Errorf("publishing failed. Run scuro image to see whether %s was installed: %w", name, err)
	}
	if update {
		fmt.Printf("OK: Updated %s. The previous build is still on the host. Trusted keys and saved VMs did not change.\n", name)
		return nil
	}
	fmt.Printf("OK: Installed %s\n    No keys or VM definitions changed\n    Make a VM with it: scuro create -image %s -from POLICY.json LABEL\n", name, name)
	return nil
}

// Callers validate remote/name with arguments before constructing the command.
func sourceSSH(ctx context.Context, remote, name string) *exec.Cmd {
	command := "/usr/bin/flock --shared --timeout 60 /var/lib/scuro/images/.locks/" + name +
		" /usr/bin/tar --format=gnu -cf - -C /var/lib/scuro/images/" + name + " -- manifest.json manifest.sig vmlinuz root.raw"
	return commandContext(ctx, sshPath, "-T", "-oBatchMode=yes", "-oStrictHostKeyChecking=yes", "-oConnectTimeout=15",
		"-oForwardAgent=no", "-oClearAllForwardings=yes", "-oPermitLocalCommand=no", "--", remote, command)
}

// Own the process group, including SSH ProxyCommand children. Wait joins I/O.
func commandContext(ctx context.Context, path string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = 2 * time.Second
	return cmd
}

// Private staging can finish before SSH exits, but success requires all stdout
// and a successful SSH exit. No root action is possible until then.
func receive(ctx context.Context, cmd *exec.Cmd, stage, name string, keys []imagesig.PublicKey, limit int64) error {
	stderr := &boundedLog{}
	cmd.Stderr = stderr
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		stdout.Close()
		return err
	}
	// StdoutPipe is consumed here before Wait. Close it on cancellation too,
	// so a descendant retaining the descriptor cannot defeat the deadline.
	stopClose := context.AfterFunc(ctx, func() { _ = stdout.Close() })
	defer stopClose()
	lr := &io.LimitedReader{R: stdout, N: limit + 1}
	p := imagepublish.Publisher{ImagesDir: stage, Name: name, CreateOnly: true,
		Validate: func(parent, name string) (uint64, error) {
			img, err := helper.LoadImage(parent, name, false, keys)
			if err != nil {
				return 0, err
			}
			if img.Disk != nil || img.Release == 0 {
				return 0, errors.New("only release-numbered native images can be pulled")
			}
			return img.Release, nil
		},
		Minimum: func() (uint64, error) { return 0, nil }, RaiseMinimum: func(uint64) error { return nil },
	}
	_, parseErr := p.Publish(lr)
	if parseErr == nil {
		_, parseErr = io.Copy(io.Discard, lr)
		if lr.N == 0 {
			parseErr = errors.New("the transfer exceeds its size limit")
		}
	}
	if parseErr != nil {
		_ = cmd.Cancel()
	}
	waitErr := cmd.Wait()
	if err := errors.Join(parseErr, waitErr, ctx.Err()); err != nil {
		// Quote remote output rather than rendering terminal control sequences.
		return fmt.Errorf("pull refused. Nothing installed, trust unchanged: %w. Ssh output: %q", err, stderr.data)
	}
	return nil
}

type boundedLog struct{ data []byte }

func (b *boundedLog) Write(p []byte) (int, error) {
	n := len(p)
	if len(p) > 4096 {
		p = p[len(p)-4096:]
	}
	b.data = append(b.data, p...)
	if len(b.data) > 4096 {
		b.data = b.data[len(b.data)-4096:]
	}
	return n, nil
}

func publish(cmd *exec.Cmd, dir string) error {
	rd, wr := io.Pipe()
	done := make(chan error, 1)
	go func() { err := writeBundle(wr, dir); wr.CloseWithError(err); done <- err }()
	cmd.Stdin = rd
	err := cmd.Run()
	rd.CloseWithError(err)
	return errors.Join(err, <-done)
}

// Re-encode only validated regular artifacts, not untrusted transport headers.
// The root publisher independently stages and verifies these bytes again.
func writeBundle(out io.Writer, dir string) error {
	// All files come from this one directory, also when another build takes its
	// place under the same name.
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	return writeBuildFiles(out, root)
}

func writeBuildFiles(out io.Writer, root *os.Root) error {
	tw := tar.NewWriter(out)
	for _, name := range []string{"manifest.json", "manifest.sig", "vmlinuz", "root.raw"} {
		f, err := root.Open(name)
		if err != nil {
			return err
		}
		fi, err := f.Stat()
		if err == nil && !fi.Mode().IsRegular() {
			err = fmt.Errorf("%s is not a regular file", name)
		}
		if err == nil {
			err = tw.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0o644, Size: fi.Size()})
		}
		if err == nil {
			_, err = io.CopyN(tw, f, fi.Size())
		}
		if err = errors.Join(err, f.Close()); err != nil {
			return err
		}
	}
	return tw.Close()
}
