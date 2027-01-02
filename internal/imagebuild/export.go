package imagebuild

import (
	"bytes"
	"context"
	"crypto/sha256"
	debugbuild "debug/buildinfo"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"syscall"

	"scuro/internal/buildinfo"
	"scuro/internal/buildinspect"
	"scuro/internal/roottar"
	"scuro/internal/workload"
)

// AssembleExport accepts a completed native workload from a disposable
// builder. Only the host supplies the resolved spec, programs and signer.
// The returned private image directory belongs to the caller. Nothing
// replaces an existing image unless installation completes via Publish.
func (b Builder) AssembleExport(ctx context.Context, r *Resolved, export roottar.Export) (string, error) {
	if r == nil || r.Spec.System != nil || !ValidName(r.Spec.Name) || r.Kernel == "" || (r.Workload == "" && r.BuilderWorkload == nil) {
		return "", errors.New("expected a resolved native workload")
	}
	if !filepath.IsAbs(b.Root) || !filepath.IsAbs(b.Agent) || b.Install && !filepath.IsAbs(b.Helper) {
		return "", errors.New("the export needs installed Scuro programs")
	}
	var w *workload.File
	if r.BuilderWorkload != nil {
		w = r.BuilderWorkload
	} else {
		st, err := os.Lstat(r.Workload)
		if err != nil {
			return "", err
		}
		if !st.Mode().IsRegular() || st.Size() > 64<<10 {
			return "", errors.New("expected a regular workload file of at most 64 KiB")
		}
		var err2 error
		w, err2 = workload.Load(r.Workload)
		if err2 != nil {
			return "", err2
		}
	}
	if w.MachineRoot() {
		return "", errors.New("the builder cannot supply a machine root")
	}
	text, err := WorkloadFile(w)
	if err != nil {
		return "", err
	}
	if len(text) > 64<<10 {
		return "", errors.New("workload exceeds guest limit")
	}
	if _, err := workload.Parse(text); err != nil {
		return "", err
	}
	id := buildinfo.Current().Agent
	binary, err := readGuestAgent(b.Agent, id)
	if err != nil {
		return "", err
	}
	return b.assembleExport(ctx, r, export, roottar.Controls{Agent: binary, Workload: text, Programs: r.Spec.Programs()}, id)
}

// WorkloadFile is the workload as the builder writes it into an image.
func WorkloadFile(w *workload.File) ([]byte, error) {
	data, err := json.MarshalIndent(w, "", "  ")
	return append(data, '\n'), err
}

// CheckGuestAgent checks that path is a regular scuro-agent executable
// matching this Scuro build, before a caller starts a builder VM.
func CheckGuestAgent(path string) error {
	_, err := readGuestAgent(path, buildinfo.Current().Agent)
	return err
}

// The installed path is a host trust decision. The source stamp identifies
// compatible builds, while the executable hash checks the exact copied bytes.
func readGuestAgent(path, expected string) ([]byte, error) {
	id, err := buildinspect.Inspect(path)
	if err != nil {
		return nil, err
	}
	if expected == "" || id.Agent != expected || id.GOARCH != runtime.GOARCH || id.GOOS != "linux" {
		return nil, errors.New("installed guest agent does not match this build")
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > 128<<20 {
		return nil, errors.New("invalid guest agent file")
	}
	data, err := io.ReadAll(io.LimitReader(f, info.Size()))
	if err != nil {
		return nil, err
	}
	if fmt.Sprintf("sha256:%x", sha256.Sum256(data)) != id.SHA256 {
		return nil, errors.New("guest agent changed during read")
	}
	program, err := debugbuild.Read(bytes.NewReader(data))
	if err != nil || program.Path != "scuro/cmd/scuro-agent" {
		return nil, errors.New("expected the Scuro guest agent")
	}
	return data, nil
}

func (b Builder) assembleExport(ctx context.Context, r *Resolved, export roottar.Export, controls roottar.Controls, agentID string) (string, error) {
	if b.Run == nil {
		return "", errors.New("missing command runner")
	}
	parent := filepath.Join(b.Root, "build", "images")
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return "", err
	}
	dir, err := os.MkdirTemp(parent, ".candidate-")
	if err != nil {
		return "", err
	}
	keep := false
	defer func() {
		if !keep {
			os.RemoveAll(dir)
		}
	}()
	a, err := roottar.Prepare(ctx, dir, export, controls, roottar.DefaultLimits())
	if err != nil {
		return "", err
	}
	defer a.Close()
	inventory := a.Inventory()
	if len(inventory) == 0 {
		return "", errors.New("missing installed package inventory")
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	b.needs, b.programs = r.Needs, controls.Programs
	// Do not start another tool or sign after a canceled export. Once the
	// helper has published, its result takes precedence over cancellation.
	b.Run = exportRunner{ctx, b.Run}
	if sign := b.Sign; sign != nil {
		b.Sign = func(dir, name string) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			return sign(dir, name)
		}
	}
	b.RootTar = func(w io.Writer) error { _, err := a.WriteTo(w); return err }
	if err := b.assembleInto("", r.Spec.Name, r.Kernel, inventory, dir, agentID, r.kernelInfo); err != nil {
		return "", err
	}
	keep = true
	return dir, nil
}

type exportRunner struct {
	ctx context.Context
	Runner
}

func (r exportRunner) Run(c Cmd) error {
	if err := r.ctx.Err(); err != nil {
		return err
	}
	return r.Runner.Run(c)
}
