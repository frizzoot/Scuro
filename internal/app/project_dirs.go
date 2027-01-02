package app

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"scuro/internal/atomicdir"
	"scuro/internal/policy"
	"scuro/internal/term"
)

// maxProjects bounds how many personal projects a list reads.
const maxProjects = 200

// PersonalProjects is the directory of the projects that project create makes,
// one directory each.
func PersonalProjects() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil || !filepath.IsAbs(home) {
		return "", errors.New("set HOME to an absolute directory for personal projects")
	}
	return filepath.Join(home, ".config", "scuro", "projects"), nil
}

// ResolveProject is the path of a project's file: scuro.json in the current
// directory for "", the personal project for a name, else the directory or file
// given.
func ResolveProject(ref string) (string, error) {
	if ref == "" {
		path := ProjectPath(".")
		if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
			return "", &HintError{Msg: "this directory has no scuro.json", Hint: "Name a project, or list them: scuro project ls"}
		}
		return path, nil
	}
	if !policy.ValidName(ref) {
		return ProjectPath(ref), nil
	}
	base, err := PersonalProjects()
	if err != nil {
		return "", err
	}
	path := filepath.Join(base, ref, ProjectFile)
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		hint := "List the projects: scuro project ls"
		if info, err := os.Stat(ref); err == nil && info.IsDir() {
			hint = "For the directory " + ref + ", use ./" + ref
		}
		return "", &HintError{Msg: "no project is named " + ref, Hint: hint}
	} else if err != nil {
		return "", err
	}
	return path, nil
}

// personalProjectPaths are the files of the personal projects, by name.
func personalProjectPaths() ([]string, []string) {
	base, err := PersonalProjects()
	if err != nil {
		return nil, []string{term.ErrText(err)}
	}
	entries, err := os.ReadDir(base)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, []string{term.ErrText(err)}
	}
	var paths, issues []string
	for _, e := range entries {
		if !e.IsDir() || !policy.ValidName(e.Name()) {
			continue
		}
		path := filepath.Join(base, e.Name(), ProjectFile)
		if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
			continue
		}
		if len(paths) == maxProjects {
			issues = append(issues, fmt.Sprintf("Only the first %d projects were read", maxProjects))
			break
		}
		paths = append(paths, path)
	}
	return paths, issues
}

// ScanProjects reads and checks every personal project. The saved VMs'
// policies are read from be once for all of them.
func ScanProjects(be Backend) ([]ProjectResult, []string) {
	paths, issues := personalProjectPaths()
	vms := NewVMPolicies(be)
	rows := []ProjectResult{}
	for _, path := range paths {
		rows = append(rows, ReadProjectAt(path, vms))
	}
	if issues == nil {
		issues = []string{} // scripts can always iterate it
	}
	return rows, issues
}

// ProjectIndex reads only the members of every personal project, for VM
// details and choices.
func ProjectIndex() ([]ProjectResult, []string) {
	paths, issues := personalProjectPaths()
	rows := []ProjectResult{}
	for _, path := range paths {
		r, err := readProjectIndex(path)
		if err != nil {
			issues = append(issues, term.Sentence(term.ErrText(err)))
			continue
		}
		rows = append(rows, r)
	}
	return rows, issues
}

// ProjectJSON is the project file's text. It is checked as a project file
// would be read.
func ProjectJSON(p *policy.Project) ([]byte, error) {
	data, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return nil, err
	}
	data = append(data, '\n')
	if len(data) > policy.MaxSize {
		return nil, fmt.Errorf("the project would be %d bytes, the limit is %d", len(data), policy.MaxSize)
	}
	if _, err := policy.ParseProject(data); err != nil {
		return nil, err
	}
	return data, nil
}

// emptyProject is a project with no members and nothing recorded.
func emptyProject() *policy.Project {
	return &policy.Project{Version: 1, Members: []policy.ProjectMember{}, Routes: []policy.ProjectRoute{}, HostExec: []string{}}
}

// CreateEmptyProject makes a personal project with no members and returns
// the path of its file.
func CreateEmptyProject(name string) (string, error) {
	if !policy.ValidName(name) {
		return "", errors.New("cannot create the project. Use 1 to 63 lowercase letters, digits or hyphens, starting with a letter")
	}
	base, err := PersonalProjects()
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(base, 0700); err != nil {
		return "", err
	}
	dir := filepath.Join(base, name)
	made := true
	if err := os.Mkdir(dir, 0700); err != nil {
		if !errors.Is(err, os.ErrExist) {
			return "", err
		}
		// A deleted project can leave its directory with other files in it:
		// the name is free again, and the files stay as they are.
		info, lerr := os.Lstat(dir)
		if _, ferr := os.Lstat(filepath.Join(dir, ProjectFile)); lerr != nil || !info.IsDir() || !errors.Is(ferr, os.ErrNotExist) {
			return "", fmt.Errorf("cannot create the project. A project named %s exists", name)
		}
		made = false
	}
	data, err := ProjectJSON(emptyProject())
	if err == nil {
		var root *os.Root
		if root, err = os.OpenRoot(dir); err == nil {
			err = WriteProjectFileNew(root, ProjectFile, data)
			root.Close()
		}
	}
	if err != nil {
		if made {
			os.Remove(dir)
		}
		if errors.Is(err, os.ErrExist) {
			err = fmt.Errorf("cannot create the project. A project named %s exists", name)
		}
		return "", err
	}
	return filepath.Join(dir, ProjectFile), nil
}

// IsPersonalProject reports whether the project file at path is a personal
// project, under ~/.config/scuro/projects, rather than a directory of policy
// files. Only a personal project can be renamed.
func IsPersonalProject(path string) bool {
	base, err := PersonalProjects()
	return err == nil && filepath.Dir(filepath.Dir(path)) == base
}

// RenameProject renames a personal project's directory and returns the path
// of its file.
func RenameProject(ref, name string) (string, error) {
	if !policy.ValidName(name) {
		return "", errors.New("cannot rename the project. Use 1 to 63 lowercase letters, digits or hyphens, starting with a letter")
	}
	e, err := OpenProjectEdit(ref)
	if err != nil {
		return "", err
	}
	defer e.Close()
	dir := filepath.Dir(e.path)
	base, err := PersonalProjects()
	if err != nil {
		return "", err
	}
	if filepath.Dir(dir) != base {
		return "", errors.New("cannot rename a project outside the personal projects. Rename its directory instead")
	}
	if info, err := os.Lstat(dir); err != nil || !info.IsDir() {
		return "", errors.New("cannot rename the project. Its directory is a symbolic link")
	}
	dst := filepath.Join(base, name)
	if err := atomicdir.RenameNoReplace(dir, dst); err != nil {
		if errors.Is(err, os.ErrExist) {
			return "", fmt.Errorf("cannot rename the project. A project named %s exists", name)
		}
		return "", err
	}
	return filepath.Join(dst, ProjectFile), nil
}
