// Package ociimport reads a container image saved as a tar file (docker save,
// or an OCI image layout) and unpacks its layers into a directory, safely.
//
// The tar file is untrusted input. Nothing in it can write outside the target
// directory, device nodes are skipped, setuid bits are dropped, and size and
// count limits bound what a hostile archive can use. Each layer is checked
// against the diff ID in the image config during unpacking, so a layer
// that was swapped or damaged is refused.
//
// This package only prepares a root tree. Turning it into a signed image is
// the image builder's job (imagebuild.Builder.Assemble).
package ociimport

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"path"
	"strings"
)

// Limits bound what an archive may use.
type Limits struct {
	MaxLayers    int   // layers in the image
	MaxEntries   int   // tar entries across all layers
	MaxBytes     int64 // total unpacked file bytes
	MaxFileBytes int64 // one file
	MaxPathLen   int   // bytes in a path
}

// DefaultLimits are generous for real images and small enough to stop a bomb.
var DefaultLimits = Limits{
	MaxLayers:    128,
	MaxEntries:   2_000_000,
	MaxBytes:     32 << 30,
	MaxFileBytes: 16 << 30,
	MaxPathLen:   4096,
}

const maxJSON = 8 << 20 // manifest and config files are small

// Config is the part of the image configuration Scuro uses.
type Config struct {
	Architecture string `json:"architecture"`
	OS           string `json:"os"`
	Config       struct {
		User       string   `json:"User"`
		Env        []string `json:"Env"`
		Entrypoint []string `json:"Entrypoint"`
		Cmd        []string `json:"Cmd"`
		WorkingDir string   `json:"WorkingDir"`
	} `json:"config"`
	RootFS struct {
		Type    string   `json:"type"`
		DiffIDs []string `json:"diff_ids"`
	} `json:"rootfs"`
}

// Image is an opened archive.
type Image struct {
	Path   string
	Config Config
	// Layers are the layer file names inside the archive, bottom first.
	Layers []string
	// Digest is the SHA-256 of the config, the image's ID.
	Digest string
	// Tags are the names the archive gives the image, if any.
	Tags []string

	entry map[string]int // the entry of each layer, counted from 1
}

type blobs map[string][]byte

// isIndex names the two files that say where everything else is.
func isIndex(name string) bool { return name == "manifest.json" || name == "index.json" }

// Open reads the archive's manifest and config. It does not read the layers.
func Open(file string, lim Limits) (*Image, error) {
	f, err := os.Open(file)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	// Only the index files are kept from the first pass. The manifest and the
	// config are read afterwards by name, so memory use does not grow with the
	// archive.
	small, names, err := scan(f, lim, isIndex)
	if err != nil {
		return nil, err
	}
	img := &Image{Path: file, entry: map[string]int{}}
	var cfgName string
	switch {
	case small["manifest.json"] != nil:
		var m []struct {
			Config   string
			RepoTags []string
			Layers   []string
		}
		if err := json.Unmarshal(small["manifest.json"], &m); err != nil {
			return nil, fmt.Errorf("manifest.json: %w", err)
		}
		if len(m) != 1 {
			return nil, fmt.Errorf("the archive holds %d images. Save one image per file", len(m))
		}
		cfgName, img.Layers, img.Tags = cleanName(m[0].Config), cleanNames(m[0].Layers), m[0].RepoTags
	case small["index.json"] != nil:
		cfgName, img.Layers, err = ociLayout(small["index.json"], func(name string) ([]byte, error) { return readEntry(f, lim, name) })
		if err != nil {
			return nil, err
		}
	default:
		return nil, errors.New("not a container image archive (no manifest.json or index.json). Make one with: docker save IMAGE -o image.tar")
	}
	cfgData, err := readEntry(f, lim, cfgName)
	if err != nil {
		return nil, err
	}
	if cfgData == nil {
		return nil, fmt.Errorf("image config %q is missing or too large", cfgName)
	}
	sum := sha256.Sum256(cfgData)
	img.Digest = "sha256:" + hex.EncodeToString(sum[:])
	// A config named after its digest (blobs/sha256/HEX, or HEX.json) must match it.
	base := strings.TrimSuffix(path.Base(cfgName), ".json")
	if len(base) == 64 && isHex(base) && base != hex.EncodeToString(sum[:]) {
		return nil, fmt.Errorf("image config %s does not match its name", cfgName)
	}
	if err := json.Unmarshal(cfgData, &img.Config); err != nil {
		return nil, fmt.Errorf("image config: %w", err)
	}
	if len(img.Layers) == 0 || len(img.Layers) > lim.MaxLayers {
		return nil, fmt.Errorf("image has %d layers (allowed 1 to %d)", len(img.Layers), lim.MaxLayers)
	}
	if len(img.Config.RootFS.DiffIDs) != len(img.Layers) {
		return nil, fmt.Errorf("image has %d layers but %d diff IDs", len(img.Layers), len(img.Config.RootFS.DiffIDs))
	}
	for _, l := range img.Layers {
		if names[l] == 0 {
			return nil, fmt.Errorf("layer %q is missing from the archive", l)
		}
		img.entry[l] = names[l]
	}
	return img, nil
}

// ociLayout follows index.json to the manifest, then to the config and layers.
// get returns the content of one archive entry, or nil when it is missing or too large.
func ociLayout(index []byte, get func(name string) ([]byte, error)) (cfg string, layers []string, err error) {
	var idx struct {
		Manifests []struct {
			MediaType string `json:"mediaType"`
			Digest    string `json:"digest"`
		} `json:"manifests"`
	}
	if err := json.Unmarshal(index, &idx); err != nil {
		return "", nil, fmt.Errorf("index.json: %w", err)
	}
	if len(idx.Manifests) != 1 {
		return "", nil, fmt.Errorf("the archive holds %d images. Save one image per file", len(idx.Manifests))
	}
	mname, err := blobName(idx.Manifests[0].Digest)
	if err != nil {
		return "", nil, err
	}
	mdata, err := get(mname)
	if err != nil {
		return "", nil, err
	}
	if mdata == nil {
		return "", nil, fmt.Errorf("manifest %s is missing or too large", mname)
	}
	if err := checkDigest(idx.Manifests[0].Digest, mdata); err != nil {
		return "", nil, err
	}
	var m struct {
		Config    struct{ Digest string }   `json:"config"`
		Layers    []struct{ Digest string } `json:"layers"`
		Manifests []json.RawMessage         `json:"manifests"`
	}
	if err := json.Unmarshal(mdata, &m); err != nil {
		return "", nil, fmt.Errorf("image manifest: %w", err)
	}
	if len(m.Manifests) > 0 {
		return "", nil, errors.New("the archive holds an image for several platforms. Save it for one platform")
	}
	if cfg, err = blobName(m.Config.Digest); err != nil {
		return "", nil, err
	}
	cfgData, err := get(cfg)
	if err != nil {
		return "", nil, err
	}
	if err := checkDigest(m.Config.Digest, cfgData); err != nil {
		return "", nil, err
	}
	for _, l := range m.Layers {
		n, err := blobName(l.Digest)
		if err != nil {
			return "", nil, err
		}
		layers = append(layers, n)
	}
	return cfg, layers, nil
}

func blobName(digest string) (string, error) {
	algo, hexs, ok := strings.Cut(digest, ":")
	if !ok || algo != "sha256" || len(hexs) != 64 || !isHex(hexs) {
		return "", fmt.Errorf("unsupported digest %q (only sha256)", digest)
	}
	return "blobs/sha256/" + hexs, nil
}

func checkDigest(digest string, data []byte) error {
	if data == nil {
		return fmt.Errorf("blob %s is missing", digest)
	}
	sum := sha256.Sum256(data)
	if "sha256:"+hex.EncodeToString(sum[:]) != digest {
		return fmt.Errorf("blob %s does not match its digest", digest)
	}
	return nil
}

func isHex(s string) bool {
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func cleanName(n string) string { return path.Clean(strings.TrimPrefix(n, "./")) }

func cleanNames(ns []string) []string {
	out := make([]string, len(ns))
	for i, n := range ns {
		out[i] = cleanName(n)
	}
	return out
}

// scan walks the archive from the start. It lists the regular files with the
// number of their entry, counted from 1, and keeps the content of those that
// keep accepts, up to maxJSON bytes each. The last entry of a name counts, as
// when the archive is extracted.
func scan(f *os.File, lim Limits, keep func(name string) bool) (blobs, map[string]int, error) {
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return nil, nil, err
	}
	small := blobs{}
	names := map[string]int{}
	tr := tar.NewReader(f)
	for n := 0; ; n++ {
		h, err := tr.Next()
		if err == io.EOF {
			return small, names, nil
		}
		if err != nil {
			return nil, nil, fmt.Errorf("reading archive: %w", err)
		}
		if n >= lim.MaxEntries {
			return nil, nil, errors.New("archive has too many entries")
		}
		if len(h.Name) > lim.MaxPathLen {
			return nil, nil, errors.New("archive has an entry with a name that is too long")
		}
		if h.Typeflag != tar.TypeReg {
			continue
		}
		name := cleanName(h.Name)
		names[name] = n + 1
		if h.Size <= maxJSON && keep(name) {
			data, err := io.ReadAll(io.LimitReader(tr, maxJSON+1))
			if err != nil {
				return nil, nil, fmt.Errorf("reading %s: %w", name, err)
			}
			small[name] = data
		} else if small[name] != nil {
			delete(small, name) // a later, larger entry of the same name wins
		}
	}
}

// readEntry returns the content of one archive entry, or nil when the archive
// has no such file or it is larger than maxJSON.
func readEntry(f *os.File, lim Limits, name string) ([]byte, error) {
	small, _, err := scan(f, lim, func(n string) bool { return n == name })
	if err != nil {
		return nil, err
	}
	return small[name], nil
}

// openLayer finds layer name in the archive and returns its uncompressed
// stream. After EOF, Close verifies the stored blob digest and releases the
// file. Closing an incomplete stream abandons it without draining the input.
func (img *Image) openLayer(name string) (io.ReadCloser, error) {
	f, err := os.Open(img.Path)
	if err != nil {
		return nil, err
	}
	tr := tar.NewReader(f)
	for n := 1; ; n++ {
		h, err := tr.Next()
		if err == nil && n > img.entry[name] {
			err = errors.New("the archive changed")
		}
		if err != nil {
			f.Close()
			return nil, fmt.Errorf("layer %q not found: %w", name, err)
		}
		if n == img.entry[name] && h.Typeflag == tar.TypeReg && cleanName(h.Name) == name {
			break
		}
	}
	// Hash the stored bytes as well as the decoded diff ID: recompressing a
	// layer can preserve its diff ID while violating the manifest descriptor.
	lr := &layerReader{file: f}
	var raw io.Reader = tr
	if digest, ok := strings.CutPrefix(name, "blobs/sha256/"); ok {
		lr.want = digest
		lr.hash = sha256.New()
		raw = io.TeeReader(tr, lr.hash)
		lr.raw = raw
	}
	// A layer is a gzip or a plain tar; look at the first bytes.
	br := &peekReader{r: raw}
	magic, _ := br.peek(2)
	var rd io.Reader = br
	if len(magic) == 2 && magic[0] == 0x1f && magic[1] == 0x8b {
		zr, err := gzip.NewReader(br)
		if err != nil {
			f.Close()
			return nil, fmt.Errorf("layer %s: %w", name, err)
		}
		rd = zr
		lr.gzip = zr
	}
	lr.reader = rd
	return lr, nil
}

// raw is the compressed stream after any bytes already consumed by gzip. All
// bytes, including read-ahead and trailing padding, pass through hash once.
type layerReader struct {
	reader io.Reader
	done   bool
	file   *os.File
	gzip   *gzip.Reader
	raw    io.Reader
	hash   hash.Hash
	want   string
}

func (r *layerReader) Read(p []byte) (int, error) {
	n, err := r.reader.Read(p)
	if err == io.EOF {
		r.done = true
	}
	return n, err
}

func (r *layerReader) Close() error {
	var err error
	if r.raw != nil && r.done {
		_, err = io.Copy(io.Discard, r.raw)
		if err == nil && hex.EncodeToString(r.hash.Sum(nil)) != r.want {
			err = errors.New("layer blob does not match its manifest digest")
		}
	}
	if r.gzip != nil {
		err = errors.Join(err, r.gzip.Close())
	}
	return errors.Join(err, r.file.Close())
}

type peekReader struct {
	r   io.Reader
	buf []byte
}

func (p *peekReader) peek(n int) ([]byte, error) {
	for len(p.buf) < n {
		b := make([]byte, n-len(p.buf))
		m, err := p.r.Read(b)
		p.buf = append(p.buf, b[:m]...)
		if err != nil {
			return p.buf, err
		}
	}
	return p.buf, nil
}

func (p *peekReader) Read(b []byte) (int, error) {
	if len(p.buf) > 0 {
		n := copy(b, p.buf)
		p.buf = p.buf[n:]
		return n, nil
	}
	return p.r.Read(b)
}
