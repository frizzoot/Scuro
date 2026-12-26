// Package imageinventory reads inventories only after authenticating their signed
// image identity. It neither boots images nor executes their programs.
package imageinventory

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode"

	"scuro/internal/helper"
	"scuro/internal/imagesig"
	"scuro/internal/packageinventory"
)

type Result struct {
	ManifestDigest  string
	RootHash        string
	InventoryDigest string
	Release         uint64
	Inventory       *packageinventory.Inventory // nil means unknown, never zero packages
}

type runFunc func(context.Context, *os.File, int, []string) ([]byte, error)

// Read checks the trusted signature, pinned kernel, complete dm-verity root and
// signed inventory digest. Both external readers use the same open root inode.
// requireRoot is false only for deliberately selected local build artifacts.
func Read(ctx context.Context, dir, name string, requireRoot bool, keys []imagesig.PublicKey) (*Result, error) {
	return read(ctx, dir, name, requireRoot, keys, run)
}

func read(ctx context.Context, dir, name string, requireRoot bool, keys []imagesig.PublicKey, execute runFunc) (*Result, error) {
	image, err := helper.LoadImage(dir, name, requireRoot, keys)
	if err != nil {
		return nil, err
	}
	result := &Result{ManifestDigest: image.ManifestDigest, RootHash: image.Verity.RootHash, InventoryDigest: image.InventorySHA256, Release: image.Release}
	if image.InventorySHA256 == "" {
		return result, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	root, err := verifiedRoot(ctx, image, execute)
	if err != nil {
		return nil, fmt.Errorf("inventory: %w", err)
	}
	defer root.Close()
	data, err := execute(ctx, root, packageinventory.MaxSize, []string{"dump.erofs", "--cat", "--path=/" + packageinventory.Path, "/proc/self/fd/3"})
	if err != nil {
		return nil, fmt.Errorf("inventory: read verified inventory: %w", err)
	}
	sum := sha256.Sum256(data)
	if !strings.EqualFold(hex.EncodeToString(sum[:]), image.InventorySHA256) {
		return nil, errors.New("inventory: signed inventory digest mismatch")
	}
	inv, err := packageinventory.Decode(data)
	if err != nil {
		return nil, err
	}
	result.Inventory = inv
	return result, nil
}

// VerifyRoot checks the complete data and hash tree of a loaded native image.
func VerifyRoot(ctx context.Context, image *helper.Image) error {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	f, err := verifiedRoot(ctx, image, run)
	if err != nil {
		return err
	}
	return f.Close()
}

func verifiedRoot(ctx context.Context, image *helper.Image, execute runFunc) (*os.File, error) {
	v := image.Verity
	rootHash, hashErr := hex.DecodeString(v.RootHash)
	salt, saltErr := hex.DecodeString(v.Salt)
	if v.DataBlocks == 0 || v.DataBlocks > 1<<24 || hashErr != nil || len(rootHash) != 32 || saltErr != nil || len(salt) == 0 || len(salt) > 256 {
		return nil, errors.New("invalid signed verity parameters")
	}
	root, err := os.OpenFile(image.Root, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	st, err := root.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() < int64(v.DataBlocks*4096) {
		root.Close()
		return nil, errors.New("invalid root image")
	}
	args := []string{"veritysetup", "verify", "--data-blocks=" + strconv.FormatUint(v.DataBlocks, 10), "--hash-offset=" + strconv.FormatUint(v.DataBlocks*4096, 10), "--salt=" + v.Salt, "/proc/self/fd/3", "/proc/self/fd/3", v.RootHash}
	if _, err := execute(ctx, root, 4096, args); err != nil {
		root.Close()
		return nil, fmt.Errorf("verity verification failed: %w", err)
	}
	return root, nil
}

type limitedOutput struct {
	bytes.Buffer
	limit    int
	cancel   context.CancelFunc
	overflow bool
}

func (w *limitedOutput) Write(p []byte) (int, error) {
	if w.Len()+len(p) > w.limit {
		w.overflow = true
		w.cancel()
		return 0, errors.New("inventory: output too large")
	}
	return w.Buffer.Write(p)
}

func run(ctx context.Context, root *os.File, limit int, argv []string) ([]byte, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stdout := &limitedOutput{limit: limit, cancel: cancel}
	stderr := &limitedOutput{limit: 4096, cancel: cancel}
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.ExtraFiles = []*os.File{root}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	err := cmd.Run()
	if stdout.overflow || stderr.overflow {
		return nil, errors.New("inventory: reader output exceeded bound")
	}
	if err != nil {
		diagnostic := strings.Map(func(r rune) rune {
			if unicode.IsControl(r) && r != '\n' && r != '\t' {
				return -1
			}
			return r
		}, strings.ToValidUTF8(stderr.String(), "?"))
		return nil, fmt.Errorf("%s: %w: %s", argv[0], err, strings.TrimSpace(diagnostic))
	}
	return stdout.Bytes(), nil
}
