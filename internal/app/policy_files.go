package app

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"scuro/internal/helperipc"
	"scuro/internal/policy"
)

const MaxPolicyFiles = 200

// PolFile is one policy file found on disk.
type PolFile struct {
	Path     string
	Dir      string // as shown: ~/... for the home directory
	File     string
	Text     []byte
	Pol      *policy.Policy // nil if the file does not pass the checks
	Problems []string
	// Unread says why the file could not be read; "" when it was read.
	// A file that was read but is not a valid policy has only Problems.
	Unread   string
	Writable bool
}

// ScanPolicyDirs reads the *.json files of dirs (regular files, or links to
// them, none over the size limit), except valid scuro.json projects, and
// checks each one with the same parser the daemon uses. It also says what it
// could not read: a directory that exists but cannot be listed, a path that is not a
// directory, a policy file that cannot be read, or files past the limit of
// maxPolicyFiles. A directory that does not exist holds no policies and is
// no problem. A file that was read but is not a valid policy is no scan
// problem: it is in the list, with its Problems.
//
// A link is read when it leads to a regular file, as FindPolicy finds it, so
// the list holds every file that `scuro create -from NAME` can use.
func ScanPolicyDirs(dirs []string) ([]PolFile, []string) {
	var out []PolFile
	var issues []string
	seen := map[string]bool{}
	for _, d := range dirs {
		if seen[d] {
			continue
		}
		seen[d] = true
		ents, err := os.ReadDir(d)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			issues = append(issues, "Cannot read the policy directory "+d+": "+pathErrText(err))
			continue
		}
		shown := HomeShort(d)
		for _, e := range ents {
			if !strings.HasSuffix(e.Name(), ".json") || !policyEntry(filepath.Join(d, e.Name()), e) {
				continue
			}
			if len(out) >= MaxPolicyFiles {
				issues = append(issues, fmt.Sprintf("More than %d policy files. Only the first %d were read", MaxPolicyFiles, MaxPolicyFiles))
				return out, issues
			}
			f := PolFile{Path: filepath.Join(d, e.Name()), Dir: shown, File: e.Name()}
			f.Text, err = ReadPolicyFile(f.Path)
			switch {
			case err == nil && f.File == ProjectFile && IsProject(f.Text):
				continue
			case err != nil:
				f.Unread = pathErrText(err)
				f.Text = nil
				f.Problems = []string{"Cannot read the file: " + f.Unread}
				issues = append(issues, "Cannot read the policy file "+shown+"/"+e.Name()+": "+f.Unread)
			default:
				if p, err := policy.Parse(f.Text); err != nil {
					f.Problems = strings.Split(strings.TrimSpace(err.Error()), "\n")
				} else {
					f.Pol = p
				}
				// O_NONBLOCK: the file was a regular file a moment ago, but
				// a pipe put in its place must not hold the scan.
				if w, err := os.OpenFile(f.Path, os.O_WRONLY|syscall.O_NONBLOCK, 0); err == nil {
					if st, err := w.Stat(); err == nil && st.Mode().IsRegular() {
						f.Writable = true
					}
					w.Close()
				}
			}
			out = append(out, f)
		}
	}
	return out, issues
}

// policyEntry says whether the directory entry at path is a policy file to
// read: a regular file, or a link that leads to one.
func policyEntry(path string, e fs.DirEntry) bool {
	switch t := e.Type(); {
	case t.IsRegular():
		return true
	case t&fs.ModeSymlink != 0:
		st, err := os.Stat(path)
		return err == nil && st.Mode().IsRegular()
	}
	return false
}

// ReadPolicyFile reads at most policy.MaxSize+1 bytes of a regular file,
// without waiting if the path is now something else. A variable for tests.
var ReadPolicyFile = func(path string) ([]byte, error) {
	fh, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer fh.Close()
	st, err := fh.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	return io.ReadAll(io.LimitReader(fh, policy.MaxSize+1))
}

// HomeShort writes a path in the home directory as ~/...
func HomeShort(path string) string {
	home, _ := os.UserHomeDir()
	if home != "" && home != "/" && (path == home || strings.HasPrefix(path, home+"/")) {
		return "~" + strings.TrimPrefix(path, home)
	}
	return path
}

// pathErrText is the reason of a file error, without the path the error
// repeats.
func pathErrText(err error) string {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return pe.Err.Error()
	}
	return err.Error()
}

// PolicyPaths finds, for each VM that the valid files in files name or
// connect to, the file that `scuro create -from NAME` would use (FindPolicy). A VM
// without such a file has no entry. It reads the file system, so call it
// when the files are scanned, not when a page is drawn.
func PolicyPaths(files []PolFile, dirs []string) map[string]string {
	names := map[string]bool{}
	for _, f := range files {
		if f.Pol == nil {
			continue
		}
		names[f.Pol.Name] = true
		for _, r := range f.Pol.Network.Routes {
			names[r.To] = true
		}
		for _, l := range f.Pol.Network.Listen {
			for _, from := range l.From {
				names[from] = true
			}
		}
	}
	delete(names, policy.PeerHost)
	out := map[string]string{}
	for name := range names {
		if strings.Contains(name, "/") {
			continue // a VM on a remote host
		}
		if p, err := FindPolicy(name, dirs); err == nil {
			out[name] = p
		}
	}
	return out
}

// Label is the policy's name, or the file's name if the file is not valid.
func (f PolFile) Label() string {
	if f.Pol != nil {
		return f.Pol.Name
	}
	return strings.TrimSuffix(f.File, ".json")
}

// SystemPolicyDir holds the policy files installed for every account.
var SystemPolicyDir = "/etc/scuro/policies"

// PolicyDirs is where `scuro create -from NAME` looks for NAME.json, first match wins:
// $SCURO_POLICY_PATH (colon-separated), then ~/.config/scuro/policies, then
// SystemPolicyDir. The current directory is never searched, so running
// scuro inside someone else's checkout cannot pick up their policy.
func PolicyDirs() []string {
	var dirs []string
	for _, d := range strings.Split(os.Getenv("SCURO_POLICY_PATH"), ":") {
		if d != "" {
			dirs = append(dirs, d)
		}
	}
	if home, err := os.UserHomeDir(); err == nil {
		dirs = append(dirs, filepath.Join(home, ".config", "scuro", "policies"))
	}
	return append(dirs, SystemPolicyDir)
}

// FindPolicy returns the path of NAME.json in the first directory that has it.
func FindPolicy(name string, dirs []string) (string, error) {
	if !helperipc.ValidImageName(name) {
		return "", fmt.Errorf("%q is not a valid workload name (use letters, digits, - _ .)", name)
	}
	for _, d := range dirs {
		p := filepath.Join(d, name+".json")
		if fi, err := os.Stat(p); err == nil && fi.Mode().IsRegular() {
			return p, nil
		}
	}
	return "", fmt.Errorf("no policy %s.json in: %s", name, strings.Join(dirs, ", "))
}
