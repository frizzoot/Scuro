// Package secret holds key material outside the Go heap so it can be locked
// in RAM, kept out of core dumps, and zeroed the moment it is released.
//
// Go's garbage collector may copy or keep heap bytes for a long time. A
// Buffer normally lives in an anonymous mapping instead. Locking (mlock) and
// dump exclusion (MADV_DONTDUMP) are best effort; mapping failure falls back
// to the heap. Destroy zeroes the buffer and unmaps it when mapped.
//
// Limits, stated plainly: a caller that copies the bytes into a normal slice
// (for example by passing them to a library that keeps its own copy) takes
// that copy out of this protection. Use Wipe on such copies when you can.
// Where the OS cannot lock memory the Buffer still works, zeroes on Destroy,
// and Locked reports false.
package secret

import (
	"errors"
	"io"
	"os"
	"runtime"
)

// ErrDestroyed is returned when a Buffer is used after Destroy.
var ErrDestroyed = errors.New("secret: buffer destroyed")

// Wipe overwrites b with zeros. The compiler may not remove it because the
// final write goes through a runtime.KeepAlive.
func Wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
	runtime.KeepAlive(b)
}

// Buffer is a fixed-size block of protected memory. It is not safe for
// concurrent use.
type Buffer struct {
	b      []byte
	mapped bool // true when b came from mmap
	locked bool
}

// New makes a zeroed Buffer of n bytes (n > 0).
func New(n int) (*Buffer, error) {
	if n <= 0 {
		return nil, errors.New("secret: size must be positive")
	}
	return alloc(n)
}

// FromBytes copies src into a new Buffer and wipes src.
func FromBytes(src []byte) (*Buffer, error) {
	b, err := New(len(src))
	if err != nil {
		return nil, err
	}
	copy(b.b, src)
	Wipe(src)
	return b, nil
}

// Bytes returns the protected bytes. The slice is valid until Destroy.
// Do not append to it or keep it after Destroy.
func (b *Buffer) Bytes() []byte {
	if b == nil || b.b == nil {
		return nil
	}
	return b.b
}

// Len is the size in bytes, or 0 after Destroy.
func (b *Buffer) Len() int {
	if b == nil {
		return 0
	}
	return len(b.b)
}

// Locked reports whether the memory is locked in RAM (not swappable).
func (b *Buffer) Locked() bool { return b != nil && b.locked }

// Destroy zeroes and releases the memory. It is safe to call more than once.
func (b *Buffer) Destroy() {
	if b == nil || b.b == nil {
		return
	}
	Wipe(b.b)
	release(b)
	b.b = nil
	b.locked = false
}

// ReadFile reads a whole file straight into a Buffer, sized by Stat, so the
// contents never sit in a heap slice. max bounds the accepted size.
func ReadFile(path string, max int) (*Buffer, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	n := st.Size()
	if n <= 0 || n > int64(max) {
		return nil, errors.New("secret: " + path + ": unexpected file size")
	}
	b, err := New(int(n))
	if err != nil {
		return nil, err
	}
	got := 0
	for got < len(b.b) {
		m, err := f.Read(b.b[got:])
		got += m
		if err != nil {
			if got == len(b.b) {
				break
			}
			b.Destroy()
			return nil, err
		}
	}
	// A file that grew since Stat would be cut short without a word.
	var more [1]byte
	if n, err := f.Read(more[:]); n != 0 || err != io.EOF {
		more[0] = 0
		b.Destroy()
		return nil, errors.New("secret: " + path + ": the file changed while it was read")
	}
	return b, nil
}
