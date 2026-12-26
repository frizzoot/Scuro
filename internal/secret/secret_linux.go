package secret

import "syscall"

const madvDontDump = 16 // MADV_DONTDUMP

func alloc(n int) (*Buffer, error) {
	mem, err := syscall.Mmap(-1, 0, n, syscall.PROT_READ|syscall.PROT_WRITE,
		syscall.MAP_ANON|syscall.MAP_PRIVATE)
	if err != nil {
		// Fall back to the heap rather than refuse to run: still zeroed on Destroy.
		return &Buffer{b: make([]byte, n)}, nil
	}
	b := &Buffer{b: mem, mapped: true}
	// Best effort: a low RLIMIT_MEMLOCK must not stop the program.
	_ = syscall.Madvise(mem, madvDontDump)
	b.locked = syscall.Mlock(mem) == nil
	return b, nil
}

func release(b *Buffer) {
	if !b.mapped {
		return
	}
	if b.locked {
		_ = syscall.Munlock(b.b)
	}
	_ = syscall.Munmap(b.b)
}
