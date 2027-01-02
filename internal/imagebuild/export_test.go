package imagebuild

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"scuro/internal/buildinspect"
	"scuro/internal/kernelstore"
	"scuro/internal/packageinventory"
	"scuro/internal/roottar"
	"scuro/internal/workload"
)

func exportFixture(t *testing.T) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, dir := range []string{"var", "var/lib", "var/lib/dpkg"} {
		if err := tw.WriteHeader(&tar.Header{Name: dir, Typeflag: tar.TypeDir, Mode: 0o755}); err != nil {
			t.Fatal(err)
		}
	}
	// The start of a static x86-64 program, as the translator of an image is.
	elf := make([]byte, 120)
	copy(elf, "\x7fELF\x02\x01\x01")
	elf[16], elf[18], elf[32], elf[54], elf[56], elf[64] = 3, 62, 64, 56, 1, 1
	for _, h := range []tar.Header{{Name: "usr", Typeflag: tar.TypeDir, Mode: 0o755}, {Name: "usr/bin", Typeflag: tar.TypeDir, Mode: 0o755},
		{Name: "usr/bin/qemu-aarch64", Size: int64(len(elf)), Mode: 0o755}} {
		if err := tw.WriteHeader(&h); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := tw.Write(elf); err != nil {
		t.Fatal(err)
	}
	const record = "Package: test\nStatus: install ok installed\nVersion: 1.0\nArchitecture: all\n"
	if err := tw.WriteHeader(&tar.Header{Name: "var/lib/dpkg/status", Size: int64(len(record)), Mode: 0o644}); err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(tw, record); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestAssembleExport(t *testing.T) {
	raw := exportFixture(t)
	for _, stage := range []string{"producer", "compressor", "checksum", "no inventory", "mkfs", "sign", "success", "programs"} {
		t.Run(stage, func(t *testing.T) {
			root, kernel := newTree(t)
			parent := filepath.Join(root, "build", "images")
			old := filepath.Join(parent, "demo")
			if err := os.MkdirAll(old, 0o700); err != nil {
				t.Fatal(err)
			}
			sentinel := filepath.Join(old, "manifest.json")
			if err := os.WriteFile(sentinel, []byte("previous"), 0o600); err != nil {
				t.Fatal(err)
			}
			data := bytes.Clone(raw)
			if stage == "checksum" {
				data[len(data)-8] ^= 1
			}
			if stage == "no inventory" {
				data = make([]byte, 1024)
			}
			fail := errors.New("deliberate failure")
			finished := false
			send := func(ctx context.Context, w io.Writer) (error, error) {
				if _, err := w.Write(data); err != nil {
					return err, nil
				}
				finished = true
				switch stage {
				case "producer":
					return fail, nil
				case "compressor":
					return nil, fail
				}
				return nil, nil
			}
			var called, signed bool
			var inventory []byte
			tools := &fakeRunner{t: t, root: root}
			run := runnerFunc(func(c Cmd) error {
				called = true
				if !finished || c.Sudo {
					t.Fatal("unexpected privileged or premature operation")
				}
				if c.Argv[0] != "mkfs.erofs" {
					return tools.Run(c)
				}
				if c.Argv[1] == "--help" {
					fmt.Fprint(c.Stdout, "--tar=f")
					return nil
				}
				if stage == "mkfs" {
					return fail
				}
				tr := tar.NewReader(c.Stdin)
				for {
					h, err := tr.Next()
					if err == io.EOF {
						break
					}
					if err != nil {
						return err
					}
					if h.Name == packageinventory.Path {
						inventory, err = io.ReadAll(tr)
						if err != nil {
							return err
						}
					}
				}
				return os.WriteFile(c.Argv[len(c.Argv)-1], []byte("raw"), 0o600)
			})
			b := Builder{Root: root, Run: run, Sign: func(dir, name string) error {
				signed = true
				if stage == "sign" {
					return fail
				}
				return fakeSign(dir, name)
			}}
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			r := &Resolved{Spec: Spec{Name: "demo"}, Kernel: kernel, Needs: Needs{Scratch: true}}
			id, programs := strings.Repeat("a", 64), ""
			if stage == "programs" {
				programs = "arm64"
			}
			dir, err := b.assembleExport(ctx, r, send, roottar.Controls{Agent: []byte("host agent"), Workload: []byte("workload"), Programs: programs}, id)
			if b.RootTar != nil || b.needs.Scratch || b.programs != "" {
				t.Fatal("builder state changed")
			}
			previous, e := os.ReadFile(sentinel)
			if e != nil || string(previous) != "previous" {
				t.Fatal("previous image was replaced")
			}
			if stage != "success" && stage != "programs" {
				if err == nil || dir != "" {
					t.Fatal("expected failure without a candidate")
				}
				if called != (stage == "mkfs" || stage == "sign") || signed != (stage == "sign") {
					t.Fatalf("side effects: tools=%t sign=%t", called, signed)
				}
				files, err := os.ReadDir(parent)
				if err != nil || len(files) != 1 {
					t.Fatalf("partial image: %v %v", files, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !signed || len(inventory) == 0 {
				t.Fatal("missing signature or inventory")
			}
			m, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
			if err != nil {
				t.Fatal(err)
			}
			var result struct {
				Agent     string `json:"agent_sha256"`
				Inventory string `json:"inventory_sha256"`
				Needs     Needs  `json:"needs"`
				Programs  string `json:"programs"`
			}
			if err := json.Unmarshal(m, &result); err != nil {
				t.Fatal(err)
			}
			if result.Agent != id || result.Inventory != fmt.Sprintf("%x", sha256.Sum256(inventory)) || !result.Needs.Scratch ||
				result.Programs != programs || strings.Contains(string(m), "programs") != (programs != "") {
				t.Fatalf("wrong signed fields: %s", m)
			}
		})
	}
}

func TestAssembleExportNilRunner(t *testing.T) {
	root, kernel := newTree(t)
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	b := Builder{Root: root}
	r := &Resolved{Spec: Spec{Name: "demo"}, Kernel: kernel}
	if dir, err := b.assembleExport(ctx, r, func(context.Context, io.Writer) (error, error) { return nil, nil }, roottar.Controls{Agent: []byte("a"), Workload: []byte("w")}, ""); err == nil || dir != "" {
		t.Fatalf("expected error for nil runner, got dir=%q err=%v", dir, err)
	}
}

func TestAssembleExportBuilderWorkloadValidation(t *testing.T) {
	root, kernel := newTree(t)
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	agentFile := filepath.Join(root, "scuro-agent")
	if err := os.WriteFile(agentFile, []byte("not-a-binary"), 0o700); err != nil {
		t.Fatal(err)
	}
	b := Builder{Root: root, Agent: agentFile}
	noop := func(context.Context, io.Writer) (error, error) { return nil, nil }

	// Rejects a machine-root workload supplied via BuilderWorkload without opening disk paths.
	rMachine := &Resolved{
		Spec:            Spec{Name: "demo"},
		Kernel:          kernel,
		BuilderWorkload: &workload.File{Argv: []string{"/sbin/init"}, Root: "vault"},
	}
	if _, err := b.AssembleExport(ctx, rMachine, noop); err == nil || !strings.Contains(err.Error(), "machine root") {
		t.Fatalf("expected machine root rejection, got %v", err)
	}

	// Accepts BuilderWorkload with empty r.Workload and proceeds to guest agent verification.
	rPortable := &Resolved{
		Spec:            Spec{Name: "demo"},
		Kernel:          kernel,
		BuilderWorkload: &workload.File{Argv: []string{"/usr/bin/sleep", "infinity"}, UID: 1000, GID: 1000},
	}
	if _, err := b.AssembleExport(ctx, rPortable, noop); err == nil || strings.Contains(err.Error(), "expected a resolved native workload") {
		t.Fatalf("expected AssembleExport to accept BuilderWorkload and proceed to agent check, got %v", err)
	}
}

func TestInstalledAgentBytes(t *testing.T) {
	bin := os.Getenv("SCURO_TEST_AGENT")
	if bin == "" {
		t.Skip("set SCURO_TEST_AGENT to a stamped scuro-agent executable")
	}
	id, err := buildinspect.Inspect(bin)
	if err != nil {
		t.Fatal(err)
	}
	data, err := readGuestAgent(bin, id.Agent)
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprintf("sha256:%x", sha256.Sum256(data)) != id.SHA256 {
		t.Fatal("agent mismatch")
	}
	if _, err := readGuestAgent(bin, "wrong"); err == nil {
		t.Fatal("accepted mismatched agent")
	}
}

func TestExportInRealEROFS(t *testing.T) {
	mkfs, dump := os.Getenv("SCURO_TEST_MKFS_EROFS"), os.Getenv("SCURO_TEST_DUMP_EROFS")
	if mkfs == "" || dump == "" {
		t.Skip("set SCURO_TEST_MKFS_EROFS and SCURO_TEST_DUMP_EROFS")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	help, err := exec.CommandContext(ctx, dump, "--help").CombinedOutput()
	if !bytes.Contains(help, []byte("--cat")) {
		if !bytes.Contains(help, []byte("--path")) {
			t.Fatalf("dump.erofs help: %v %.512s", err, help)
		}
		t.Skip("host dump.erofs does not support --cat")
	}
	src := exportFixture(t)
	controls := roottar.Controls{Agent: bytes.Repeat([]byte("host agent\n"), 8192), Workload: []byte("host workload")}
	a, err := roottar.Prepare(ctx, t.TempDir(), func(ctx context.Context, w io.Writer) (error, error) {
		_, err := w.Write(src)
		return err, nil
	}, controls, roottar.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	for _, mode := range []string{"none", "lz4", "zstd"} {
		t.Run(mode, func(t *testing.T) {
			raw := filepath.Join(t.TempDir(), "root.raw")
			target := &kernelstore.Info{EROFSZip: []string{"lz4", "zstd"}}
			b := &Builder{Compression: mode, RootTar: func(w io.Writer) error { _, err := a.WriteTo(w); return err },
				Run: runnerFunc(func(c Cmd) error {
					cmd := exec.CommandContext(ctx, mkfs, c.Argv[1:]...)
					cmd.Stdin, cmd.Stdout, cmd.Stderr = c.Stdin, c.Stdout, c.Stderr
					return cmd.Run()
				})}
			flags, err := b.erofsFlags(target)
			if err != nil {
				t.Fatal(err)
			}
			opt := map[string]string{"lz4": "-zlz4hc", "zstd": "-zzstd"}[mode]
			if opt != "" && !slices.Contains(flags, opt) {
				t.Skipf("host mkfs.erofs does not support %s", mode)
			}
			args := append([]string{"mkfs.erofs", "-T0", "-U", "00000000-0000-0000-0000-000000000000"}, flags...)
			if err := runStream(b.Run, Cmd{Argv: append(args, "--tar=f", raw)}, b.RootTar); err != nil {
				t.Fatalf("mkfs: %v", err)
			}
			for path, want := range map[string][]byte{"usr/lib/scuro/agent": controls.Agent, "etc/scuro/workload.json": controls.Workload, packageinventory.Path: a.Inventory()} {
				out, err := exec.CommandContext(ctx, dump, "--cat", "--path=/"+path, raw).CombinedOutput()
				if err != nil {
					t.Fatalf("read %s: %v: %.512s", path, err, out)
				}
				if !bytes.Equal(out, want) {
					t.Fatalf("read %s: content differs (got %d bytes, want %d)", path, len(out), len(want))
				}
			}
		})
	}
}
