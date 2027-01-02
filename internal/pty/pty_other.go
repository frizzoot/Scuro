//go:build !linux

package pty

import (
	"errors"
	"os"
)

// Open needs Linux, where the VMs run.
func Open(cols, rows uint16) (master, slave *os.File, err error) {
	return nil, nil, errors.New("a terminal for another program needs Linux")
}

// Resize does nothing, because Open makes no terminal here.
func Resize(master *os.File, cols, rows uint16) error { return nil }
