package app

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"scuro/internal/kernelstore"
	"scuro/internal/term"
	"scuro/internal/upgrade"
)

// kernelCheckEvery bounds how long the dashboard shows a kernel verdict
// without verifying again, even when nothing it can see has changed.
const kernelCheckEvery = 30 * time.Second

// kernelCache holds the last kernel and image-kernel verdicts with the file
// facts they were computed from. Verifying hashes every kernel bundle and
// every image's kernel, which is too much to do on each 2 s refresh.
var kernelCache struct {
	mu     sync.Mutex
	key    string
	at     time.Time
	k      []KernelInfo
	images []ImageKernel
}

// cachedKernels returns the installed kernels and the kernel of each image.
// They are verified again when any file they depend on changes (a key
// added, revoked or replaced changes the keys directory), when the last
// check is older than kernelCheckEvery, or when force is set (the user
// pressed r or opened the section). The dashboard only displays these
// verdicts: the helper verifies the kernel again when a VM starts.
func cachedKernels(force bool) ([]KernelInfo, []ImageKernel) {
	env := os.Getenv("SCURO_KERNEL")
	key := KernelFacts(KernelStoreDir, KernelKeysDir, DefaultImagesDir, env)
	c := &kernelCache
	c.mu.Lock()
	defer c.mu.Unlock()
	if !force && c.key == key && time.Since(c.at) < kernelCheckEvery {
		return c.k, c.images
	}
	k := InstalledKernels(KernelStoreDir, env)
	images := ImageKernels(DefaultImagesDir, k)
	c.key, c.at, c.k, c.images = key, time.Now(), k, images
	return k, images
}

// KernelFacts describes, by name, size, modification time and inode, the
// files a kernel verdict depends on. Reading it is a few stat calls.
func KernelFacts(store, keys, images, env string) string {
	var b strings.Builder
	stat := func(path string) {
		st, err := os.Lstat(path)
		if err != nil {
			fmt.Fprintf(&b, "%s:-\n", path)
			return
		}
		var ino uint64
		if sys, ok := st.Sys().(*syscall.Stat_t); ok {
			ino = sys.Ino
		}
		fmt.Fprintf(&b, "%s:%d:%d:%d\n", path, st.Size(), st.ModTime().UnixNano(), ino)
	}
	dir := func(path string) {
		stat(path)
		ents, _ := os.ReadDir(path)
		for _, e := range ents {
			stat(filepath.Join(path, e.Name()))
		}
	}
	for _, kind := range []string{"cpu", "gpu"} {
		stat(filepath.Join(store, kind, "current.json"))
		gens := filepath.Join(store, kind, "generations")
		stat(gens)
		ents, _ := os.ReadDir(gens)
		for _, e := range ents {
			dir(filepath.Join(gens, e.Name()))
		}
	}
	dir(keys)
	if env != "" {
		stat(env)
	}
	stat(images)
	ents, _ := os.ReadDir(images)
	for _, e := range ents {
		dir(filepath.Join(images, e.Name()))
	}
	return b.String()
}

// KindLabel is how a kernel kind is shown: CPU, GPU or Custom.
func KindLabel(kind string) string {
	if kind == "cpu" || kind == "gpu" {
		return strings.ToUpper(kind)
	}
	return term.UpperFirst(kind)
}

// KernelInfo is one guest kernel file.
type KernelInfo struct {
	Release uint64 `json:"release,omitempty"`
	KeyID   string `json:"key_id,omitempty"`
	Kind    string `json:"kind"` // "cpu", "gpu", or "custom" for $SCURO_KERNEL
	Path    string `json:"path"`
	Version string `json:"version,omitempty"` // "6.18.60-scuro-cpu"
	// Label is managed only after publisher and payload verification; explicit raw files are custom.
	Label  string `json:"label,omitempty"`
	SHA256 string `json:"sha256,omitempty"`
	Built  int64  `json:"built,omitempty"` // file time, Unix seconds
	Error  string `json:"error,omitempty"`
}

// ImageKernel says which kernel an installed image boots.
type ImageKernel struct {
	Image   string `json:"image"`
	Version string `json:"version,omitempty"`
	SHA256  string `json:"sha256,omitempty"`
	// State: "current" (the same file as an installed kernel), "older" (a
	// lower version than the newest installed kernel), "different" (another
	// build, not older by version), "own" (an imported disk boots the kernel
	// inside it) or "unknown".
	State string `json:"state"`
	// Kind is the installed kernel it matches, when State is "current".
	Kind string `json:"kind,omitempty"`
}

func InspectKernel(kind, path string) KernelInfo {
	k := KernelInfo{Kind: kind, Path: path, Label: "custom"}
	info, err := kernelstore.Inspect(path)
	if err != nil {
		k.Error = term.ErrText(err)
		if errors.Is(err, os.ErrNotExist) {
			k.Error = "not found"
		}
		return k
	}
	k.Version = info.Version
	k.SHA256 = info.SHA256
	k.Built = info.Built
	return k
}

// InstalledKernels lists the kernels scuro build would use: the cpu and gpu
// kernels in dir, and $SCURO_KERNEL when it names another file.
func InstalledKernels(dir, env string) []KernelInfo {
	return ListManagedKernels(dir, env, kernelstore.New(dir, KernelKeysDir).Current)
}

// VersionLess compares dotted kernel versions numerically.
func VersionLess(a, b string) bool { return upgrade.VersionLess(a, b) }

// ImageKernels reads, for every installed image, which kernel it boots, and
// compares it with the installed kernels.
func ImageKernels(imagesDir string, kernels []KernelInfo) []ImageKernel {
	ents, _ := os.ReadDir(imagesDir)
	targets := map[string]KernelInfo{}
	for _, k := range kernels {
		if k.Error == "" && (k.Kind == "cpu" || k.Kind == "gpu") {
			targets[k.Kind] = k
		}
	}
	var out []ImageKernel
	for _, e := range ents {
		if !e.IsDir() || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		ik := ImageKernel{Image: e.Name(), State: "unknown"}
		b, err := ReadSmallFile(filepath.Join(imagesDir, e.Name(), "manifest.json"), 64<<10)
		if err != nil {
			out = append(out, ik)
			continue
		}
		var m struct {
			Boot         string          `json:"boot"`
			Disk         json.RawMessage `json:"disk"`
			Kernel       string          `json:"kernel"`
			KernelSHA256 string          `json:"kernel_sha256"`
		}
		if json.Unmarshal(b, &m) != nil {
			out = append(out, ik)
			continue
		}
		if m.Kernel == "" && m.Boot == "disk" && len(m.Disk) > 0 && string(m.Disk) != "null" {
			ik.State = "own"
			out = append(out, ik)
			continue
		}
		if m.Kernel == "" || filepath.Base(m.Kernel) != m.Kernel || m.Kernel == "." || m.Kernel == ".." {
			out = append(out, ik)
			continue
		}
		actual, err := kernelstore.Inspect(filepath.Join(imagesDir, e.Name(), m.Kernel))
		if err != nil || actual.SHA256 != m.KernelSHA256 {
			out = append(out, ik)
			continue
		}
		ik.SHA256 = actual.SHA256
		ik.Version = actual.Version
		ik.State = "different"
		for _, k := range kernels {
			if k.Error == "" && k.SHA256 != "" && k.SHA256 == ik.SHA256 {
				ik.State, ik.Kind = "current", k.Kind
				break
			}
		}
		if ik.State != "current" {
			for kind, target := range targets {
				if strings.HasSuffix(ik.Version, "-scuro-"+kind) && VersionLess(ik.Version, target.Version) {
					ik.State = "older"
					ik.Kind = kind
				}
			}
		}
		out = append(out, ik)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Image < out[j].Image })
	return out
}

func ReadSmallFile(path string, limit int64) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		return nil, errors.New("not a regular manifest")
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if int64(len(data)) > limit {
		return nil, errors.New("manifest too large")
	}
	return data, err
}

var KernelStoreDir = kernelstore.DefaultDir

var KernelKeysDir = kernelstore.DefaultKeys

func ListManagedKernels(dir, env string, read func(string) (*kernelstore.Info, error)) []KernelInfo {
	var out []KernelInfo
	for _, kind := range []string{"cpu", "gpu"} {
		k := KernelInfo{Kind: kind, Path: filepath.Join(dir, kind, "current.json"), Label: "managed"}
		info, err := read(kind)
		if err != nil {
			k.Error = term.ErrText(err)
			if errors.Is(err, kernelstore.ErrNotInstalled) {
				k.Error = "not found"
			}
		} else {
			k.Path = info.Path
			k.Version = info.Version
			k.SHA256 = info.KernelSHA256
			k.Release = info.Release
			k.KeyID = info.KeyID
			if st, err := os.Stat(info.Path); err == nil {
				k.Built = st.ModTime().Unix()
			}
		}
		out = append(out, k)
	}
	if env != "" {
		out = append(out, InspectKernel("custom", env))
	}
	return out
}
