//go:build linux

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"scuro/internal/arch"
	"scuro/internal/helper"
	"scuro/internal/imagesig"
	"scuro/internal/kernelstore"
)

func TestVerifyReleaseAuthenticatesMatchedImageAndKernel(t *testing.T) {
	verity, err := exec.LookPath("veritysetup")
	if err != nil {
		t.Skip("veritysetup is needed for a real data/hash tree")
	}
	t.Setenv("LC_ALL", "C")
	t.Cleanup(arch.SetHost("amd64")) // the release has a kernel for x86-64
	dir := t.TempDir()
	write := func(name string, data []byte) {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	key := func(name, scope string) *imagesig.PrivateKey {
		t.Helper()
		pub, seed, err := imagesig.Generate()
		if err != nil {
			t.Fatal(err)
		}
		defer clear(seed)
		priv, err := imagesig.ParsePrivate(seed)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(priv.Destroy)
		write(name+"/publisher.pub", append(pub, []byte("scope "+scope+"\n")...))
		return priv
	}
	kernelKey, imageKey := key("kernels", "cpu"), key("images", "debian")
	kernel := make([]byte, 4096)
	copy(kernel[0x202:], "HdrS")
	binary.LittleEndian.PutUint16(kernel[0x20e:], 0x100)
	copy(kernel[0x300:], "6.18.64-scuro-cpu")
	write("vmlinuz", kernel)
	config := "CONFIG_LOCALVERSION=\"-scuro-cpu\"\n# CONFIG_MODULES is not set\n"
	for _, opt := range strings.Fields("DM_VERITY EROFS_FS BLK_DEV_DM DM_CRYPT XFS_FS BTRFS_FS PARTITION_ADVANCED MSDOS_PARTITION EFI_PARTITION CPU_MITIGATIONS") {
		config += "CONFIG_" + opt + "=y\n"
	}
	write("config", []byte(config))
	var bundle bytes.Buffer
	if err := kernelstore.Pack(&bundle, "cpu", filepath.Join(dir, "vmlinuz"), filepath.Join(dir, "config"), "", 1, kernelKey); err != nil {
		t.Fatal(err)
	}
	write("cpu.tar", bundle.Bytes())
	write("debian/root.raw", bytes.Repeat([]byte{1}, 8192))
	raw := filepath.Join(dir, "debian", "root.raw")
	output, err := exec.Command(verity, "format", "--data-blocks=2", "--hash-offset=8192", raw, raw).CombinedOutput()
	if err != nil {
		t.Fatalf("verity format: %v\n%s", err, output)
	}
	var rootHash, salt string
	for _, line := range strings.Split(string(output), "\n") {
		if value, ok := strings.CutPrefix(line, "Root hash:"); ok {
			rootHash = strings.TrimSpace(value)
		}
		if value, ok := strings.CutPrefix(line, "Salt:"); ok {
			salt = strings.TrimSpace(value)
		}
	}
	sign := func() {
		manifest := []byte(fmt.Sprintf(`{"version":%d,"release":1,"tier":"native","kernel":"vmlinuz","root":"root.raw",
"kernel_sha256":"%x","verity":{"data_blocks":2,"root_hash":"%s","salt":"%s"}}`,
			helper.ManifestVersion, sha256.Sum256(kernel), rootHash, salt))
		write("debian/vmlinuz", kernel)
		write("debian/manifest.json", manifest)
		write("debian/manifest.sig", imagesig.Sign(imageKey, "debian", manifest))
	}
	sign()
	args := []string{"-build", "-kernel-keys", filepath.Join(dir, "kernels"), "-image-keys", filepath.Join(dir, "images"), dir}
	if err := verifyRelease(args, io.Discard); err != nil {
		t.Fatal(err)
	}

	kernel[4095] = 2
	sign()
	if err := verifyRelease(args, io.Discard); err == nil || !strings.Contains(err.Error(), "different CPU kernel") {
		t.Fatalf("expected mismatched kernel refusal, got %v", err)
	}
	kernel[4095] = 0
	sign()
	f, err := os.OpenFile(raw, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.WriteAt([]byte{2}, 4096)
	closeErr := f.Close()
	if err != nil || closeErr != nil {
		t.Fatalf("alter root block: write %v, close %v", err, closeErr)
	}
	if err := verifyRelease(args, io.Discard); err == nil || !strings.Contains(err.Error(), "verity verification failed") {
		t.Fatalf("expected corrupt root refusal, got %v", err)
	}
}
