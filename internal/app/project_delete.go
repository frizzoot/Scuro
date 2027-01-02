package app

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"scuro/internal/policy"
	"scuro/internal/term"
)

// MaxListedFiles bounds how many entries of a project directory a deletion
// review reads.
const MaxListedFiles = 1000

// shownDeletionFiles is how many file names a review row names.
const shownDeletionFiles = 5

// shownDeletionRoutes is how many routes that stay allowed a review lists.
const shownDeletionRoutes = 5

// ProjectDeletion is what deleting a personal project takes away and what
// it leaves, read before anything is deleted. Only the project file goes,
// and the directory when nothing else is in it: any other file stays, policy
// files included. A project grants nothing: each VM's own saved policy is
// what the router enforces, so every VM, policy, vault and disk stays, and
// so does the access the policies give.
type ProjectDeletion struct {
	Name, Folder, File string
	Record             string                // SHA-256 of the project file reviewed
	Others             []string              // the other entries in the directory: they stay
	More               bool                  // the directory holds more than Others lists
	ListProblem        string                // the directory could not be listed
	Problem            string                // the project file could not be read as a project
	VMs                []string              // the VM members: they stay
	PolicyFiles        []string              // the policy files of file members: they stay
	Allowed            []policy.ProjectRoute // routes the VM members' policies keep open
	HostExec           []string              // VM members whose policies keep host commands allowed
	Unknown            bool                  // a member's policy could not be read
	FolderGone         bool                  // after a deletion: the directory was removed too
}

// ReviewProjectDeletion makes the review of deleting the project r, read
// with its checks. The project file and the directory are read now.
func ReviewProjectDeletion(r ProjectResult) ProjectDeletion {
	d := ProjectDeletion{Name: r.Name, Folder: filepath.Dir(r.Path), File: r.Path, Problem: r.Problem}
	vm := func(name string) bool {
		return slices.ContainsFunc(r.Members, func(m MemberState) bool { return m.Name == name && m.Kind != "file" })
	}
	for _, m := range r.Members {
		if m.Kind == "file" {
			d.PolicyFiles = append(d.PolicyFiles, m.File)
			continue
		}
		d.VMs = append(d.VMs, m.Name)
		d.Unknown = d.Unknown || m.Problem != ""
	}
	for _, c := range r.Checks {
		switch {
		case c.Check == CheckHostExec && vm(c.To) && c.Found == FoundOn:
			d.HostExec = append(d.HostExec, c.To)
		case c.Check == CheckHostExec && vm(c.To) && c.Found == CheckUnknown:
			d.Unknown = true
		case c.Check != CheckRoute || !vm(c.From) && !vm(c.To):
			// Host commands that stay off, and routes between policy
			// files, which no VM runs, leave nothing open.
		case c.Found == CheckAgreed || c.Found == FoundOutside || c.Found == StatusRemote:
			d.Allowed = append(d.Allowed, policy.ProjectRoute{From: c.From, To: c.To, Port: c.Port})
		case c.Found == CheckUnknown:
			d.Unknown = true
		}
	}
	if data, err := readRecord(d.File); err == nil {
		d.Record = fmt.Sprintf("%x", sha256.Sum256(data))
	} else if d.Problem == "" {
		d.Problem = term.ErrText(err)
	}
	others, more, err := otherProjectFiles(d.Folder)
	d.Others, d.More = others, more
	if err != nil {
		d.ListProblem = term.ErrText(err)
	}
	return d
}

// readRecord reads a project file without following a link.
func readRecord(path string) ([]byte, error) {
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	defer root.Close()
	return projectRead(root, filepath.Base(path))
}

// otherProjectFiles lists what a project directory holds besides its project
// file, sorted: a directory in it ends in "/". Nothing in it is deleted.
func otherProjectFiles(dir string) ([]string, bool, error) {
	f, err := os.OpenFile(dir, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, false, err
	}
	defer f.Close()
	entries, err := f.ReadDir(MaxListedFiles + 1)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, false, err
	}
	var out []string
	for _, e := range entries {
		switch {
		case e.Name() == ProjectFile:
		case e.IsDir():
			out = append(out, e.Name()+"/")
		default:
			out = append(out, e.Name())
		}
	}
	more := len(entries) > MaxListedFiles
	if more {
		out = out[:min(len(out), MaxListedFiles)]
	}
	slices.Sort(out)
	return out, more, nil
}

// PersonalProjectDir is the project file and the directory of the personal
// project ref. A project directory elsewhere belongs to the user, and a directory
// without a project file is not a project.
func PersonalProjectDir(ref string) (string, string, error) {
	path, err := ResolveProject(ref)
	if err != nil {
		return "", "", err
	}
	if filepath.Base(path) != ProjectFile || !IsPersonalProject(path) {
		return "", "", &HintError{Msg: "cannot delete a project outside the personal projects",
			Hint: "To stop using a directory as a project, delete its scuro.json file. The policy files stay"}
	}
	dir := filepath.Dir(path)
	if info, err := os.Lstat(dir); err != nil {
		return "", "", err
	} else if !info.IsDir() {
		return "", "", errors.New("cannot delete the project. Its directory is a symbolic link")
	}
	if info, err := os.Lstat(path); err != nil || !info.Mode().IsRegular() {
		return "", "", fmt.Errorf("cannot delete the project. %s has no project file %s", HomeShort(dir), ProjectFile)
	}
	return path, dir, nil
}

// ErrProjectChanged refuses a deletion whose review is no longer true.
var ErrProjectChanged = &HintError{Msg: "the project changed after the review. Nothing was deleted",
	Hint: "Review the deletion again with -dry-run"}

// Base stands for what the review shows and the project file it is about,
// for DeleteProject to compare.
func (d ProjectDeletion) Base() string {
	text, err := json.Marshal([]any{d.File, d.Record, d.Rows()})
	if err != nil {
		panic(err) // plain data
	}
	return fmt.Sprintf("%x", sha256.Sum256(text))
}

// DeleteProject deletes the project file of the personal project ref, and
// its directory when nothing else is in it, and returns the review it deleted
// by. With base, the review read again under the project's lock must have
// that Base, the project file byte for byte included. Every other file in
// the directory stays.
func DeleteProject(be Backend, ref, base string) (ProjectDeletion, error) {
	path, dir, err := PersonalProjectDir(ref)
	if err != nil {
		return ProjectDeletion{}, err
	}
	lock, err := os.OpenFile(dir, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return ProjectDeletion{}, err
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		if errors.Is(err, syscall.EWOULDBLOCK) {
			err = errors.New("another change to the project is in progress. Try again")
		}
		return ProjectDeletion{}, err
	}
	d := ReviewProjectDeletion(ReadProject(path, be))
	if d.Record == "" {
		return d, fmt.Errorf("cannot delete the project. %s", d.Problem)
	}
	if base != "" && base != d.Base() {
		return d, ErrProjectChanged
	}
	if err := os.Remove(path); err != nil {
		return d, fmt.Errorf("cannot delete the project: %s", term.ErrText(err))
	}
	// Only an empty directory goes: a file that came meanwhile stays.
	d.FolderGone = os.Remove(dir) == nil
	return d, nil
}

// Rows are what goes and what stays, one fact in each row.
func (d ProjectDeletion) Rows() [][2]string {
	rows := [][2]string{{"Deleted", "The project file " + term.Clean(HomeShort(d.File))}, {"Directory", d.folderText()}}
	kept := "Every VM, with its saved policy, vault and disk. The project has no VM members"
	switch {
	case d.Problem != "":
		kept = "Every VM, with its saved policy, vault and disk. The members are not known: the project file cannot be read"
	case len(d.VMs) == 1:
		kept = "The VM " + d.VMs[0] + ", with its saved policy, vault and disk"
	case len(d.VMs) > 1:
		kept = "The VMs " + JoinNames(d.VMs) + ", with their saved policies, vaults and disks"
	}
	rows = append(rows, [2]string{"Kept", kept})
	if len(d.PolicyFiles) > 0 {
		rows = append(rows, [2]string{"Policy Files", JoinNames(d.PolicyFiles) + ". They stay in the directory: files, not saved VM policies"})
	}
	rows = append(rows, [2]string{"Access", "Unchanged. Deleting a project changes no policy"})
	for i, r := range d.Allowed {
		if i == shownDeletionRoutes {
			rows = append(rows, [2]string{"Still Allowed", CountWord(len(d.Allowed)-i, "more route", "more routes")})
			break
		}
		rows = append(rows, [2]string{"Still Allowed", RouteText(r)})
	}
	switch len(d.HostExec) {
	case 0:
	case 1:
		rows = append(rows, [2]string{"Host Commands", d.HostExec[0] + ". Still allowed by its policy"})
	default:
		rows = append(rows, [2]string{"Host Commands", JoinNames(d.HostExec) + ". Still allowed by their policies"})
	}
	if d.Unknown {
		rows = append(rows, [2]string{"Unknown", "Some access is not listed: a policy cannot be read"})
	}
	return rows
}

// folderText says whether the directory goes: only when nothing else is in it.
func (d ProjectDeletion) folderText() string {
	folder := term.Clean(HomeShort(d.Folder))
	switch {
	case d.ListProblem != "":
		return folder + ". Kept: what else is in it cannot be listed"
	case len(d.Others) == 0:
		return folder + ". Deleted: nothing else is in it"
	}
	names := make([]string, 0, shownDeletionFiles)
	for _, f := range d.Others[:min(len(d.Others), shownDeletionFiles)] {
		names = append(names, term.Clean(f))
	}
	list := strings.Join(names, ", ")
	if n := len(d.Others) - len(names); d.More {
		list += ", and more"
	} else if n > 0 {
		list += fmt.Sprintf(", and %d more", n)
	}
	count := CountWord(len(d.Others), "other file", "other files")
	if d.More {
		count = "more than " + count
	}
	return folder + ". Kept, with " + count + ": " + list
}

// Question is the question asked before the deletion.
func (d ProjectDeletion) Question() string {
	return fmt.Sprintf("Delete the project %s? The VMs, their policies and any other file stay.", term.Clean(d.Name))
}

// JSON is the review as project delete -json gives it.
func (d ProjectDeletion) JSON(dryRun bool) map[string]any {
	var unknown []string
	if d.ListProblem != "" {
		unknown = append(unknown, "files")
	}
	if d.Problem != "" {
		unknown = append(unknown, "members")
	}
	if d.Unknown || d.Problem != "" {
		unknown = append(unknown, "access")
	}
	folderGoes := d.ListProblem == "" && len(d.Others) == 0
	if !dryRun {
		folderGoes = d.FolderGone
	}
	out := map[string]any{
		"action": "project delete", "project": d.Name, "dry_run": dryRun,
		"deleted":       map[string]any{"file": d.File, "folder": folderGoes},
		"folder":        d.Folder,
		"kept_files":    nonNil(d.Others),
		"more_files":    d.More,
		"policy_files":  nonNil(d.PolicyFiles),
		"kept_vms":      nonNil(d.VMs),
		"still_allowed": routesJSON(d.Allowed),
		"host_exec":     nonNil(d.HostExec),
		"problem":       nilIfEmpty(d.Problem),
		"unknown":       nonNil(unknown),
	}
	if dryRun {
		out["base"] = d.Base()
	}
	return out
}
