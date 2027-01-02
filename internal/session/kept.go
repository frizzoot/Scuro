package session

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// A file with Keep is for a command that starts without this session, such as one
// in a terminal. That can be long after the client has gone, so the command that reads the
// file deletes it, with Done.

const keptPrefix = "file-"

// keptFor is how long such a file waits for its command.
const keptFor = 24 * time.Hour

// keptFolder makes the private directory of a file with Keep, or says why it cannot.
func (p Places) keptFolder() (folder, why string) {
	if p.Kept == "" {
		return "", "This account has no directory for the file"
	}
	if err := os.MkdirAll(p.Kept, 0o700); err != nil {
		return "", err.Error()
	}
	if p.sweep() >= maxOpen {
		return "", fmt.Sprintf("More than %d files wait for their commands", maxOpen)
	}
	folder, err := os.MkdirTemp(p.Kept, keptPrefix)
	if err != nil {
		return "", err.Error()
	}
	return folder, ""
}

// sweep deletes the files that no command took, and counts the others.
func (p Places) sweep() (waiting int) {
	if p.Kept == "" {
		return 0
	}
	all, _ := os.ReadDir(p.Kept)
	for _, e := range all {
		info, err := e.Info()
		switch {
		case err != nil || !e.IsDir() || !strings.HasPrefix(e.Name(), keptPrefix):
		case time.Since(info.ModTime()) > keptFor:
			os.RemoveAll(filepath.Join(p.Kept, e.Name()))
		default:
			waiting++
		}
	}
	return waiting
}

// IsKept reports a file with Keep. kept is the directory of Places.
func IsKept(kept, file string) bool {
	folder := filepath.Dir(filepath.Clean(file))
	return kept != "" && filepath.Dir(folder) == filepath.Clean(kept) && strings.HasPrefix(filepath.Base(folder), keptPrefix)
}

// Done deletes a file with Keep after the command that read it. Any other file stays.
func Done(kept, file string) {
	if IsKept(kept, file) {
		os.RemoveAll(filepath.Dir(filepath.Clean(file)))
	}
}
