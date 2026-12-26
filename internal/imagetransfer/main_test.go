package imagetransfer

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"scuro/internal/helper"
	"scuro/internal/imagesig"
	"scuro/internal/policy"
)

// A subprocess models the SSH contract: arbitrary bytes followed by an exit
// status, including failure after a fully valid tar stream. No SSH/sudo/KVM.
func TestTransferProcess(t *testing.T) {
	if os.Getenv("SCURO_TRANSFER_TEST") != "1" {
		return
	}
	data, err := os.ReadFile(os.Getenv("SCURO_TRANSFER_FILE"))
	if err != nil {
		os.Exit(90)
	}
	if os.Getenv("SCURO_TRANSFER_WAIT") == "1" {
		os.Stdout.Write(data[:1])
		time.Sleep(time.Minute)
	} else {
		os.Stdout.Write(data)
	}
	fmt.Fprint(os.Stderr, "remote diagnostic\x1b[31m")
	n, _ := strconv.Atoi(os.Getenv("SCURO_TRANSFER_EXIT"))
	os.Exit(n)
}

func transport(t *testing.T, ctx context.Context, data []byte, code int, wait bool) *exec.Cmd {
	t.Helper()
	path := filepath.Join(t.TempDir(), "transport.tar")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := commandContext(ctx, os.Args[0], "-test.run=^TestTransferProcess$")
	cmd.Env = append(os.Environ(), "SCURO_TRANSFER_TEST=1", "SCURO_TRANSFER_FILE="+path, fmt.Sprintf("SCURO_TRANSFER_EXIT=%d", code))
	if wait {
		cmd.Env = append(cmd.Env, "SCURO_TRANSFER_WAIT=1")
	}
	return cmd
}

func fixture(t *testing.T) (map[string][]byte, []imagesig.PublicKey) {
	t.Helper()
	pubData, privData, err := imagesig.Generate()
	if err != nil {
		t.Fatal(err)
	}
	pub, err := imagesig.ParsePublic(pubData)
	if err != nil {
		t.Fatal(err)
	}
	priv, err := imagesig.ParsePrivate(privData)
	if err != nil {
		t.Fatal(err)
	}
	kernel := []byte("test kernel")
	sum := sha256.Sum256(kernel)
	m := helper.Manifest{Version: helper.ManifestVersion, Release: 1, Tier: policy.TierNative, Kernel: "vmlinuz", Root: "root.raw", KernelSHA256: hex.EncodeToString(sum[:])}
	m.Verity.DataBlocks, m.Verity.RootHash, m.Verity.Salt = 1, strings.Repeat("a", 64), "-"
	manifest, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return map[string][]byte{"manifest.json": manifest, "manifest.sig": imagesig.Sign(priv, "base", manifest), "vmlinuz": kernel, "root.raw": []byte("test root; verified by dm-verity at boot")}, []imagesig.PublicKey{pub}
}

func archive(t *testing.T, files map[string][]byte, mutate func(*tar.Header), extra bool) []byte {
	t.Helper()
	var out bytes.Buffer
	tw := tar.NewWriter(&out)
	names := []string{"manifest.json", "manifest.sig", "vmlinuz", "root.raw"}
	if extra {
		names = append(names, "manifest.sig")
	}
	for _, name := range names {
		h := &tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0o777, Size: int64(len(files[name]))}
		if mutate != nil {
			mutate(h)
		}
		if h.Typeflag != tar.TypeReg {
			h.Size = 0
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if h.Typeflag == tar.TypeReg {
			if _, err := tw.Write(files[name]); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func TestReceiveCompleteSignedBundle(t *testing.T) {
	files, keys := fixture(t)
	stage := t.TempDir()
	ctx := context.Background()
	cmd := transport(t, ctx, archive(t, files, nil, false), 0, false)
	if err := receive(ctx, cmd, stage, "base", keys, maxTransfer); err != nil {
		t.Fatal(err)
	}
	for name, want := range files {
		path := filepath.Join(stage, "base", name)
		got, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("%s: %q %v", name, got, err)
		}
		fi, err := os.Stat(path)
		if err != nil || fi.Mode().Perm() != 0o644 {
			t.Fatalf("mode was inherited: %v %v", fi, err)
		}
	}
	var out bytes.Buffer
	if err := writeBundle(&out, filepath.Join(stage, "base")); err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(&out)
	for range 4 {
		if _, err := tr.Next(); err != nil {
			t.Fatal(err)
		}
		if _, err := io.Copy(io.Discard, tr); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := tr.Next(); err != io.EOF {
		t.Fatalf("unexpected extra entry: %v", err)
	}
}

func TestReceiveRefusals(t *testing.T) {
	for _, kind := range []string{"ssh failure after complete archive", "truncated", "traversal", "link", "hard link", "duplicate", "unknown entry", "oversized manifest", "missing artifact", "wrong signer", "wrong scope", "changed kernel", "transport limit", "excess padding", "interrupted"} {
		t.Run(kind, func(t *testing.T) {
			files, keys := fixture(t)
			var mutate func(*tar.Header)
			extra, code, limit := false, 0, maxTransfer
			switch kind {
			case "ssh failure after complete archive":
				code = 23
			case "traversal":
				mutate = func(h *tar.Header) { h.Name = "../outside" }
			case "link":
				mutate = func(h *tar.Header) { h.Typeflag = tar.TypeSymlink; h.Linkname = "/etc/shadow" }
			case "hard link":
				mutate = func(h *tar.Header) { h.Typeflag = tar.TypeLink; h.Linkname = "vmlinuz" }
			case "duplicate":
				extra = true
			case "unknown entry":
				mutate = func(h *tar.Header) { h.Name = "key.pub" }
			case "oversized manifest":
				files["manifest.json"] = bytes.Repeat([]byte("x"), (64<<10)+1)
			case "missing artifact":
				delete(files, "root.raw")
			case "wrong signer":
				_, keys = fixture(t)
			case "wrong scope":
				keys[0].Scope = []string{"other-*"}
			case "changed kernel":
				files["vmlinuz"] = []byte("changed kernel")
			case "transport limit":
				limit = 10
			}
			data := archive(t, files, mutate, extra)
			if kind == "excess padding" {
				limit = int64(len(data)) + 10
				data = append(data, make([]byte, 64)...)
			}
			if kind == "truncated" {
				data = data[:len(data)/2]
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if kind == "interrupted" {
				ctx, cancel = context.WithTimeout(ctx, 200*time.Millisecond)
				defer cancel()
			}
			stage := t.TempDir()
			err := receive(ctx, transport(t, ctx, data, code, kind == "interrupted"), stage, "base", keys, limit)
			if err == nil {
				t.Fatal("unsafe transfer accepted")
			}
			if strings.Contains(err.Error(), "\x1b") {
				t.Fatal("remote control sequence rendered")
			}
			if kind == "ssh failure after complete archive" && !strings.Contains(err.Error(), "exit status 23") {
				t.Fatalf("lost SSH status: %v", err)
			}
			// Nothing leaves this private directory. The run-level defer owns
			// its cleanup even when a complete stream precedes SSH failure.
			if err := os.RemoveAll(stage); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestArgumentBoundaries(t *testing.T) {
	for _, args := range [][]string{nil, {"-oProxyCommand=bad"}, {"host;id"}, {"host\n"}, {"host", "../base"}, {"host", "-base"}, {"host", "base", "policy.json"}} {
		if _, _, err := arguments(args); err == nil {
			t.Fatalf("accepted %q", args)
		}
	}
	for _, host := range []string{"user@host", "my-alias", "user@[::1]"} {
		if _, name, err := arguments([]string{host}); err != nil || name != "debian" {
			t.Fatalf("%s: %s %v", host, name, err)
		}
	}
}

func TestPublisherEarlyExitJoinsProducer(t *testing.T) {
	files, _ := fixture(t)
	// Larger than a pipe buffer, so the producer must be released when the
	// failed command stops consuming its stdin.
	files["root.raw"] = make([]byte, 8<<20)
	dir := t.TempDir()
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := transport(t, ctx, nil, 25, false)
	if err := publish(cmd, dir); err == nil {
		t.Fatal("publisher failure swallowed")
	}
}

func TestRunRefusesBadArgumentsBeforeAnyWork(t *testing.T) {
	for _, args := range [][]string{nil, {"-oProxyCommand=x", "base"}, {"user@host", "../x"}, {"a", "b", "c"}} {
		if err := Run(context.Background(), args); err == nil {
			t.Errorf("Run(%q) accepted", args)
		}
	}
	if err := Run(context.Background(), nil); err == nil || !strings.HasPrefix(err.Error(), "usage:") {
		t.Errorf("usage error: %v", err)
	}
}
