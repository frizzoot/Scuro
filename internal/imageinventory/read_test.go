package imageinventory

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"scuro/internal/helper"
	"scuro/internal/imagesig"
	"scuro/internal/packageinventory"
)

func fixture(t *testing.T, marker bool) (string, []imagesig.PublicKey, []byte) {
	t.Helper()
	dir := t.TempDir()
	image := filepath.Join(dir, "test-image")
	os.Mkdir(image, 0755)
	inv, err := packageinventory.FromDPKG(strings.NewReader("Package: curl\nVersion: 8.12.1-1\nArchitecture: amd64\nStatus: install ok installed\n"))
	if err != nil {
		t.Fatal(err)
	}
	data, _ := packageinventory.Encode(inv)
	sum := sha256.Sum256(data)
	kernel := []byte("kernel")
	khash := sha256.Sum256(kernel)
	m := helper.Manifest{Version: helper.ManifestVersion, Release: 1, Tier: "native", Kernel: "vmlinuz", KernelSHA256: hex.EncodeToString(khash[:]), Root: "root.raw"}
	m.Verity.DataBlocks = 1
	m.Verity.RootHash = strings.Repeat("ab", 32)
	m.Verity.Salt = "ab"
	if marker {
		m.InventorySHA256 = hex.EncodeToString(sum[:])
	}
	manifest, _ := json.Marshal(m)
	pub, priv, err := imagesig.Generate()
	if err != nil {
		t.Fatal(err)
	}
	key, _ := imagesig.ParsePublic(pub)
	secret, _ := imagesig.ParsePrivate(priv)
	for name, value := range map[string][]byte{"manifest.json": manifest, "manifest.sig": imagesig.Sign(secret, "test-image", manifest), "vmlinuz": kernel, "root.raw": make([]byte, 8192)} {
		if err := os.WriteFile(filepath.Join(image, name), value, 0644); err != nil {
			t.Fatal(err)
		}
	}
	return dir, []imagesig.PublicKey{key}, data
}

func TestRealEROFSAndVerityInventory(t *testing.T) {
	for _, tool := range []string{"mkfs.erofs", "dump.erofs", "veritysetup"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip("real image inventory requires " + tool)
		}
	}
	// Older erofs-utils (1.7) have no --cat, which the inventory reader needs.
	if out, _ := exec.Command("dump.erofs", "--help").CombinedOutput(); !strings.Contains(string(out), "--cat") {
		t.Skip("real image inventory requires a dump.erofs that supports --cat")
	}
	dir := t.TempDir()
	image := filepath.Join(dir, "test-image")
	tree := filepath.Join(dir, "tree")
	os.Mkdir(image, 0755)
	os.MkdirAll(filepath.Join(tree, "var/lib/dpkg"), 0755)
	os.WriteFile(filepath.Join(tree, "var/lib/dpkg/status"), []byte("Package: curl\nVersion: 1:8.12.1-1\nArchitecture: amd64\nStatus: install ok installed\n"), 0644)
	data, err := packageinventory.Capture(tree)
	if err != nil {
		t.Fatal(err)
	}
	raw := filepath.Join(image, "root.raw")
	output, err := exec.Command("mkfs.erofs", "-T0", "-U", "00000000-0000-0000-0000-000000000000", "--all-root", raw, tree).CombinedOutput()
	if err != nil {
		t.Fatalf("mkfs.erofs: %v: %s", err, output)
	}
	st, _ := os.Stat(raw)
	blocks := (st.Size() + 4095) / 4096
	os.Truncate(raw, blocks*4096)
	output, err = exec.Command("veritysetup", "format", "--data-blocks="+strconv.FormatInt(blocks, 10), "--hash-offset="+strconv.FormatInt(blocks*4096, 10), "--salt="+strings.Repeat("ab", 32), raw, raw).CombinedOutput()
	if err != nil {
		t.Fatalf("veritysetup format: %v: %s", err, output)
	}
	var hash, salt string
	for _, line := range strings.Split(string(output), "\n") {
		if strings.HasPrefix(line, "Root hash:") {
			hash = strings.TrimSpace(strings.TrimPrefix(line, "Root hash:"))
		}
		if strings.HasPrefix(line, "Salt:") {
			salt = strings.TrimSpace(strings.TrimPrefix(line, "Salt:"))
		}
	}
	kernel := []byte("test kernel")
	khash := sha256.Sum256(kernel)
	isum := sha256.Sum256(data)
	m := helper.Manifest{Version: helper.ManifestVersion, Release: 1, Tier: "native", Kernel: "vmlinuz", KernelSHA256: hex.EncodeToString(khash[:]), InventorySHA256: hex.EncodeToString(isum[:]), Root: "root.raw"}
	m.Verity.DataBlocks = uint64(blocks)
	m.Verity.RootHash = hash
	m.Verity.Salt = salt
	manifest, _ := json.Marshal(m)
	pub, priv, _ := imagesig.Generate()
	key, _ := imagesig.ParsePublic(pub)
	secret, _ := imagesig.ParsePrivate(priv)
	os.WriteFile(filepath.Join(image, "manifest.json"), manifest, 0644)
	os.WriteFile(filepath.Join(image, "manifest.sig"), imagesig.Sign(secret, "test-image", manifest), 0644)
	os.WriteFile(filepath.Join(image, "vmlinuz"), kernel, 0644)
	result, err := Read(context.Background(), dir, "test-image", false, []imagesig.PublicKey{key})
	if err != nil {
		t.Fatal(err)
	}
	if result.Inventory.Packages[0].Version != "1:8.12.1-1" {
		t.Fatal(result)
	}
	f, err := os.OpenFile(raw, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	f.WriteAt([]byte("tampered"), 0)
	f.Close()
	if _, err := Read(context.Background(), dir, "test-image", false, []imagesig.PublicKey{key}); err == nil {
		t.Fatal("accepted corrupted root")
	}
}

func TestAuthenticatesBeforeReadersAndPinsOneRootInode(t *testing.T) {
	dir, keys, data := fixture(t, true)
	var pinned uintptr
	var commands [][]string
	result, err := read(context.Background(), dir, "test-image", false, keys, func(ctx context.Context, root *os.File, limit int, args []string) ([]byte, error) {
		commands = append(commands, args)
		if pinned == 0 {
			pinned = root.Fd()
		} else if pinned != root.Fd() {
			t.Fatal("root inode not pinned")
		}
		if args[0] == "veritysetup" {
			// Replacing the public path after verification must not change extraction's fd.
			os.Rename(filepath.Join(dir, "test-image/root.raw"), filepath.Join(dir, "test-image/old-root"))
			os.WriteFile(filepath.Join(dir, "test-image/root.raw"), []byte("replacement"), 0644)
			return nil, nil
		}
		st, _ := root.Stat()
		if st.Size() != 8192 {
			t.Fatal("reader followed replacement root")
		}
		return data, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.Inventory.Packages[0].Version != "8.12.1-1" || result.ManifestDigest == "" {
		t.Fatal(result)
	}
	if len(commands) != 2 || !reflect.DeepEqual(commands[1], []string{"dump.erofs", "--cat", "--path=/" + packageinventory.Path, "/proc/self/fd/3"}) {
		t.Fatal(commands)
	}
}

func TestSignatureVerityAndInventoryFailuresNeverBecomeUnknown(t *testing.T) {
	for _, failure := range []string{"signature", "verity", "digest", "reader"} {
		t.Run(failure, func(t *testing.T) {
			dir, keys, data := fixture(t, true)
			calls := 0
			if failure == "signature" {
				os.WriteFile(filepath.Join(dir, "test-image/manifest.sig"), []byte("bad signature"), 0644)
			}
			_, err := read(context.Background(), dir, "test-image", false, keys, func(_ context.Context, _ *os.File, _ int, args []string) ([]byte, error) {
				calls++
				if failure == "verity" || failure == "reader" && args[0] == "dump.erofs" {
					return nil, errors.New("failed")
				}
				if args[0] == "veritysetup" {
					return nil, nil
				}
				if failure == "digest" {
					return append(data, ' '), nil
				}
				return data, nil
			})
			if err == nil {
				t.Fatal("accepted unauthenticated data")
			}
			if failure == "signature" && calls != 0 {
				t.Fatal("read unsigned image before verifying")
			}
			if failure == "verity" && calls != 1 {
				t.Fatal("extracted after verity failure")
			}
		})
	}
}

func TestOldSignedImageIsUnknownWithoutCallingReaders(t *testing.T) {
	dir, keys, _ := fixture(t, false)
	result, err := read(context.Background(), dir, "test-image", false, keys, func(context.Context, *os.File, int, []string) ([]byte, error) {
		t.Fatal("read legacy root")
		return nil, nil
	})
	if err != nil || result.Inventory != nil || result.ManifestDigest == "" {
		t.Fatalf("result=%+v err=%v", result, err)
	}
}
