// Package roottar converts a completed guest filesystem into a private PAX
// archive. Guest paths are data only. They are never opened on the host.
package roottar

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
)

// Export must stop on cancellation or a write error and reap both processes.
// A producer that fails can still leave a perfectly valid gzip stream.
type Export func(context.Context, io.Writer) (producer, compressor error)

// Controls come from the host. The builder cannot supply these files.
type Controls struct {
	Agent, Workload []byte
	// Programs is the processor of the programs when the VM must translate them.
	// The export has the translator, and the host tells the agent about it.
	Programs string
}

// Limits apply independently. Plain tar uses the expanded budget. For
// gzip, the compressed budget includes the header and trailer. Entry and
// metadata budgets count input paths and links before host injection.
type Limits struct {
	MaxCompressedBytes, MaxExpandedBytes, MaxOutputBytes int64
	MaxEntries, MaxNameLen, MaxLinkLen, MaxMetadataBytes int
}

// DefaultLimits bounds a single export, including the temporary archive.
func DefaultLimits() Limits {
	return Limits{
		MaxCompressedBytes: 4 << 30, MaxExpandedBytes: 8 << 30, MaxOutputBytes: 9 << 30,
		MaxEntries: 250_000, MaxNameLen: 4096, MaxLinkLen: 4096, MaxMetadataBytes: 32 << 20,
	}
}

// Archive is ready for mkfs.erofs. Close it after the last use.
type Archive struct {
	tree      tree
	names     []string
	maxOutput int64
}

func (a *Archive) Close() error      { return a.tree.data.Close() }
func (a *Archive) Inventory() []byte { return bytes.Clone(a.tree.inventory) }
func (a *Archive) WriteTo(w io.Writer) (int64, error) {
	cw := &countingWriter{w: w, left: a.maxOutput}
	bw := bufio.NewWriterSize(cw, 256<<10)
	if err := a.tree.write(context.Background(), a.names, bw); err != nil {
		return cw.n, err
	}
	if err := bw.Flush(); err != nil {
		return cw.n, err
	}
	return cw.n, nil
}

type countingWriter struct {
	w    io.Writer
	n    int64
	left int64
}

func (c *countingWriter) Write(p []byte) (int, error) {
	if int64(len(p)) > c.left {
		return 0, errors.New("root output exceeds byte limit")
	}
	n, err := c.w.Write(p)
	c.n += int64(n)
	c.left -= int64(n)
	return n, err
}

func scratch(dir string) (*os.File, error) {
	f, err := os.CreateTemp(dir, "scuro-root-*")
	if err != nil {
		return nil, err
	}
	if err = os.Remove(f.Name()); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// Prepare validates a single plain tar or gzip member, including the end
// markers and the producer's final status, before exposing any output.
// The caller supplies a private directory and a context with a deadline.
func Prepare(ctx context.Context, dir string, export Export, controls Controls, lim Limits) (*Archive, error) {
	if _, ok := ctx.Deadline(); !ok {
		return nil, errors.New("root export needs a deadline")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if export == nil || dir == "" || len(controls.Agent) == 0 || len(controls.Workload) == 0 ||
		lim.MaxCompressedBytes <= 0 || lim.MaxExpandedBytes <= 0 || lim.MaxOutputBytes <= 0 ||
		lim.MaxEntries <= 0 || lim.MaxNameLen <= 0 || lim.MaxLinkLen <= 0 || lim.MaxMetadataBytes <= 0 {
		return nil, errors.New("missing root export input or limit")
	}
	data, err := scratch(dir)
	if err != nil {
		return nil, err
	}
	t := tree{files: make(map[string]*entry), data: data, lim: lim}
	if err := t.receive(ctx, export); err != nil {
		data.Close()
		return nil, err
	}
	if err := t.finish(controls); err != nil {
		data.Close()
		return nil, err
	}
	names := t.sortedNames()
	if err := t.checkOutputSize(ctx, names, lim.MaxOutputBytes); err != nil {
		data.Close()
		return nil, err
	}
	return &Archive{tree: t, names: names, maxOutput: lim.MaxOutputBytes}, nil
}

func (t *tree) receive(ctx context.Context, export Export) error {
	parent := ctx
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	r, w := io.Pipe()
	stop := context.AfterFunc(ctx, func() { r.CloseWithError(ctx.Err()) })
	defer stop()
	result := make(chan error, 1)
	go func() {
		p, c := export(ctx, w)
		w.Close()
		if p != nil {
			p = fmt.Errorf("root producer: %w", p)
		}
		if c != nil {
			c = fmt.Errorf("root compressor: %w", c)
		}
		result <- errors.Join(p, c)
	}()
	err := t.decode(r)
	r.CloseWithError(err)
	if err != nil {
		cancel()
	}
	status := <-result
	return errors.Join(err, status, parent.Err())
}

// Probe one byte beyond each budget. Exhausting a limit is not EOF.
type limitedReader struct {
	r    io.Reader
	left int64
}

func (r *limitedReader) Read(p []byte) (int, error) {
	if r.left == 0 && len(p) > 0 {
		n, err := r.r.Read(p[:1])
		if n > 0 {
			return 0, errors.New("root archive exceeds byte limit")
		}
		return 0, err
	}
	if int64(len(p)) > r.left {
		p = p[:r.left]
	}
	n, err := r.r.Read(p)
	r.left -= int64(n)
	return n, err
}

func (t *tree) decode(src io.Reader) error {
	wire := bufio.NewReaderSize(src, 256<<10)
	magic, err := wire.Peek(2)
	if err != nil {
		return err
	}
	var input io.Reader = wire
	if bytes.Equal(magic, []byte{0x1f, 0x8b}) {
		compressed := bufio.NewReader(&limitedReader{wire, t.lim.MaxCompressedBytes})
		gz, err := gzip.NewReader(compressed)
		if err != nil {
			return err
		}
		defer gz.Close()
		gz.Multistream(false)
		input = gz
		wire = compressed
	}
	expanded := &limitedReader{input, t.lim.MaxExpandedBytes}
	tr := tar.NewReader(expanded)
	var padding int64
	for n := 0; ; n++ {
		before := expanded.left
		h, err := tr.Next()
		if err == io.EOF {
			// archive/tar also returns EOF with zero or one end blocks.
			if before-expanded.left != padding+1024 {
				return errors.New("incomplete tar end markers")
			}
			break
		}
		if err != nil {
			return err
		}
		if n >= t.lim.MaxEntries {
			return errors.New("too many root entries")
		}
		if err := t.add(h, tr); err != nil {
			return err
		}
		padding = (-h.Size) & 511
	}
	// Read through the gzip checksum. Only whole zero blocks may follow the tar.
	var block [512]byte
	for {
		_, err := io.ReadFull(expanded, block[:])
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		if block != [512]byte{} {
			return errors.New("data after end of tar")
		}
	}
	if _, err := wire.ReadByte(); err != io.EOF {
		if err != nil {
			return err
		}
		return errors.New("trailing data after compressed root")
	}
	return nil
}
