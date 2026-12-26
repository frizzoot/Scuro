//go:build !linux

package secret

func alloc(n int) (*Buffer, error) { return &Buffer{b: make([]byte, n)}, nil }

func release(*Buffer) {}
