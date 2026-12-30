package proto

import (
	"bytes"
	"io"
	"testing"
)

// The reader and the writer keep their buffers, so a shorter frame after a
// longer one must not show bytes of it.
func TestExecFramesShareABuffer(t *testing.T) {
	var b bytes.Buffer
	w, r := ExecFrameWriter{W: &b}, ExecFrameReader{R: &b}
	long := bytes.Repeat([]byte("x"), MaxExecChunk)
	for _, data := range [][]byte{[]byte("abc"), long, nil, []byte("de")} {
		if err := w.WriteFrame(ExecStdout, data); err != nil {
			t.Fatal(err)
		}
	}
	for _, want := range [][]byte{[]byte("abc"), long, nil, []byte("de")} {
		if ch, got, err := r.ReadFrame(); err != nil || ch != ExecStdout || !bytes.Equal(got, want) {
			t.Fatalf("channel %d, %d bytes, %v", ch, len(got), err)
		}
	}
	if _, _, err := r.ReadFrame(); err != io.EOF {
		t.Fatal(err)
	}
	if n := testing.AllocsPerRun(100, func() {
		w.WriteFrame(ExecStdin, long)
		r.ReadFrame()
	}); n > 0 {
		t.Errorf("%v allocations for a frame", n)
	}
}

func BenchmarkExecFrame(b *testing.B) {
	data := make([]byte, MaxExecChunk)
	b.Run("new buffers", func(b *testing.B) {
		b.ReportAllocs()
		var pipe bytes.Buffer
		for range b.N {
			WriteExecFrame(&pipe, ExecStdin, data)
			ReadExecFrame(&pipe)
		}
	})
	b.Run("kept buffers", func(b *testing.B) {
		b.ReportAllocs()
		var pipe bytes.Buffer
		w, r := ExecFrameWriter{W: &pipe}, ExecFrameReader{R: &pipe}
		for range b.N {
			w.WriteFrame(ExecStdin, data)
			r.ReadFrame()
		}
	})
}

type shortFrameWriter struct{}

func (shortFrameWriter) Write(p []byte) (int, error) { return len(p) - 1, nil }

func TestExecFrameInto(t *testing.T) {
	var wire bytes.Buffer
	if err := WriteExecFrame(&wire, ExecStdout, []byte("abc")); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(wire.Bytes(), []byte{1, 0, 0, 0, 3, 'a', 'b', 'c'}) {
		t.Fatal(wire.Bytes())
	}
	r := ExecFrameReader{R: &wire}
	dst := make([]byte, 0, 12)
	ch, p, err := r.ReadExecFrameInto(dst)
	if err != nil || ch != ExecStdout || string(p) != "abc" || &p[0] != &dst[:1][0] || cap(p) != len(p) {
		t.Fatalf("%d %q %v", ch, p, err)
	}
	if err := WriteExecFrame(shortFrameWriter{}, ExecStdout, p); err != io.ErrShortWrite {
		t.Fatal(err)
	}
}
