//go:build !linux

package term

import (
	"errors"
	"os"
)

func MakeRaw(fd int) (func(), error) { return nil, errors.New("the dashboard needs Linux for now") }

func MakeTransparent(fd int) (func(), error) { return MakeRaw(fd) }

func IsTerminal(*os.File) bool { return false }

func TermSize(fd int) (int, int) { return 80, 24 }

func WatchSignals() (resize, quit <-chan os.Signal, stop func()) { return nil, nil, func() {} }

func DropInput(int) {}

func ReadInput(f *os.File, buf []byte) (int, error) { return f.Read(buf) }
