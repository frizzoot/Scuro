// Package buildinspect inspects installed executables without executing them.
// Kept separate so runtime identity does not pull in binary format parsers.
package buildinspect

import (
	debugbuild "debug/buildinfo"
	"debug/elf"
	"errors"
	"fmt"
	"os"
	"syscall"

	"scuro/internal/buildinfo"
)

// noteID parses one bounded standard ELF note. Go uses owner "Go" and type 4.
func noteID(data []byte, order interface{ Uint32([]byte) uint32 }) (string, error) {
	if len(data) < 16 || len(data) > 1024 {
		return "", errors.New("invalid Go build-ID note")
	}
	n, size, typ := order.Uint32(data[:4]), order.Uint32(data[4:8]), order.Uint32(data[8:12])
	if n != 4 || typ != 4 || string(data[12:16]) != "Go\x00\x00" || size == 0 || size > 1008 || int(size) > len(data)-16 {
		return "", errors.New("invalid Go build-ID note")
	}
	return string(data[16 : 16+size]), nil
}

func inspect(f *os.File) (buildinfo.Identity, error) {
	i := buildinfo.Identity{Version: buildinfo.Unknown, Revision: buildinfo.Unknown, SourceState: buildinfo.Unknown, GOOS: buildinfo.Unknown, GOARCH: buildinfo.Unknown}
	st, err := f.Stat()
	if err != nil {
		return i, err
	}
	if !st.Mode().IsRegular() || st.Size() < 1 || st.Size() > 128<<20 || st.Mode().Perm()&0o111 == 0 {
		return i, errors.New("not a bounded regular executable")
	}
	goInfo, err := debugbuild.Read(f)
	if err != nil {
		return i, fmt.Errorf("not a Go executable: %w", err)
	}
	i.GoVersion = goInfo.GoVersion
	for _, s := range goInfo.Settings {
		switch s.Key {
		case "GOOS":
			i.GOOS = s.Value
		case "GOARCH":
			i.GOARCH = s.Value
		}
	}
	e, err := elf.NewFile(f)
	if err != nil {
		return i, err
	}
	i.SHA256, err = buildinfo.HashExecutable(f)
	if err != nil {
		return i, err
	}
	if s := e.Section(".note.go.buildid"); s != nil && s.Size <= 1024 {
		data, err := s.Data()
		if err == nil {
			id, err := noteID(data, e.ByteOrder)
			if err == nil {
				stamped, err := buildinfo.ParseStamp(id, i)
				if err == nil {
					return stamped, nil
				}
			}
		}
	}
	return i, i.Validate()
}

// Inspect reads one inode through one descriptor. Never run a binary to inspect
// it; refuse links and special files before reading metadata or hashing bytes.
func Inspect(path string) (buildinfo.Identity, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return buildinfo.Identity{}, err
	}
	defer f.Close()
	before, err := f.Stat()
	if err != nil {
		return buildinfo.Identity{}, err
	}
	i, err := inspect(f)
	if err != nil {
		return buildinfo.Identity{}, err
	}
	after, err := f.Stat()
	if err != nil {
		return buildinfo.Identity{}, err
	}
	if before.Size() != after.Size() || !before.ModTime().Equal(after.ModTime()) {
		return buildinfo.Identity{}, errors.New("executable changed during inspection")
	}
	return i, nil
}
