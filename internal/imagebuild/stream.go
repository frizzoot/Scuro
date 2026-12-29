package imagebuild

import (
	"archive/tar"
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
)

// runStream owns both pipe ends and joins the producer on every command result,
// including an early tool failure. Producer failures reach the tool as read errors.
func runStream(r Runner, c Cmd, produce func(io.Writer) error) error {
	rd, wr := io.Pipe()
	done := make(chan error, 1)
	go func() { err := produce(wr); wr.CloseWithError(err); done <- err }()
	c.Stdin = rd
	err := r.Run(c)
	rd.CloseWithError(err)
	return errors.Join(err, <-done)
}

// streamNativeBundle opens only caller-readable, regular build artifacts. Root
// receives their bytes, never a host source path to open with extra authority.
func streamNativeBundle(dir string, out io.Writer) error {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	bw := bufio.NewWriterSize(out, 256<<10)
	tw := tar.NewWriter(bw)
	buf := make([]byte, 256<<10)
	for _, name := range []string{"manifest.json", "manifest.sig", "vmlinuz", "root.raw"} {
		fi, err := root.Lstat(name)
		if err != nil {
			return err
		}
		if !fi.Mode().IsRegular() {
			return fmt.Errorf("artifact %s is not a regular file", name)
		}
		if err := tw.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0o644, Size: fi.Size()}); err != nil {
			return err
		}
		f, err := root.Open(name)
		if err != nil {
			return err
		}
		n, err := io.CopyBuffer(tw, io.LimitReader(f, fi.Size()), buf)
		if err == nil && n != fi.Size() {
			err = io.ErrUnexpectedEOF
		}
		err = errors.Join(err, f.Close())
		if err != nil {
			return err
		}
	}
	if err := tw.Close(); err != nil {
		return err
	}
	return bw.Flush()
}
