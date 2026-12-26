// Package guestpath resolves paths in an offline guest filesystem.
package guestpath

import (
	"fmt"
	"io/fs"
	"os"
	"path"
	"strings"
)

// Resolve resolves links using guest semantics: even absolute link targets
// start at root. os.Root confines every host lookup, reading a link included.
// The staging tree is private and is not modified during workload translation.
func Resolve(root *os.Root, name string, canSearch func(string, fs.FileInfo) bool) (string, fs.FileInfo, error) {
	pending := strings.Split(name, "/")
	var parts []string
	links := 0
	fi, err := root.Stat(".")
	if err != nil {
		return "", nil, err
	}
	for len(pending) > 0 {
		part := pending[0]
		pending = pending[1:]
		if !fi.IsDir() {
			return "", nil, fmt.Errorf("%s is not a directory", strings.Join(parts, "/"))
		}
		current := strings.Join(parts, "/")
		if current == "" {
			current = "."
		}
		if canSearch != nil && !canSearch(current, fi) {
			return "", nil, fmt.Errorf("directory /%s is not searchable by the workload", strings.Join(parts, "/"))
		}
		switch part {
		case "", ".":
			continue
		case "..":
			if len(parts) > 0 {
				parts = parts[:len(parts)-1]
			}
		default:
			candidate := path.Join(strings.Join(parts, "/"), part)
			fi, err = root.Lstat(candidate)
			if err != nil {
				return "", nil, err
			}
			if fi.Mode()&os.ModeSymlink != 0 {
				links++
				if links > 40 {
					return "", nil, fmt.Errorf("too many symlinks resolving %q", name)
				}
				target, err := root.Readlink(candidate)
				if err != nil {
					return "", nil, err
				}
				if path.IsAbs(target) {
					parts = nil
				}
				pending = append(strings.Split(target, "/"), pending...)
			} else {
				parts = append(parts, part)
			}
		}
		resolved := strings.Join(parts, "/")
		if resolved == "" {
			resolved = "."
		}
		fi, err = root.Lstat(resolved)
		if err != nil {
			return "", nil, err
		}
	}
	rel := strings.Join(parts, "/")
	if rel == "" {
		rel = "."
	}
	return rel, fi, nil
}
