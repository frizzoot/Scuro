package app

import (
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"syscall"

	"scuro/internal/policy"
)

const ProjectFile = policy.ProjectFile

// IsProject reports a valid project file, so that a policy directory that holds
// one does not list it as a policy.
func IsProject(data []byte) bool {
	_, err := policy.ParseProject(data)
	return err == nil
}

// projectRead reads a regular file in the project directory. A pipe must not
// stall the check, even if the file changes during open.
func projectRead(root *os.Root, path string) ([]byte, error) {
	f, err := root.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	return io.ReadAll(io.LimitReader(f, policy.MaxSize+1))
}

func ProjectPolicy(root *os.Root, file string) (PolicyEnd, []byte, error) {
	data, err := projectRead(root, file)
	if err != nil {
		return PolicyEnd{}, nil, err
	}
	p, err := policy.Parse(data)
	if err != nil {
		return PolicyEnd{}, nil, fmt.Errorf("%s: %w", file, err)
	}
	return PolicyEnd{VM: p.Name, File: file, Pol: p}, data, nil
}

func WriteProjectFileNew(root *os.Root, path string, data []byte) error {
	f, err := root.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		root.Remove(path)
	}
	return err
}

// OpenRoutes are the routes that ends give, as the project records them,
// and the routes that do not work.
func OpenRoutes(p *policy.Project, ends []PolicyEnd) ([]policy.ProjectRoute, []RouteCheck) {
	open := []policy.ProjectRoute{}
	var blocked []RouteCheck
	for _, row := range projectRows(p, ends) {
		switch row.Status {
		case CheckAgreed, FoundOutside, StatusRemote:
			open = append(open, policy.ProjectRoute{From: row.From, To: row.To, Port: row.Port})
		case StatusBlocked:
			blocked = append(blocked, row)
		}
	}
	return open, blocked
}

func SortProject(p *policy.Project) {
	slices.SortFunc(p.Members, func(a, b policy.ProjectMember) int { return strings.Compare(a.Name, b.Name) })
	slices.SortFunc(p.Routes, compareRoutes)
	slices.Sort(p.HostExec)
}

func compareRoutes(a, b policy.ProjectRoute) int {
	if c := strings.Compare(a.From, b.From); c != 0 {
		return c
	}
	if c := strings.Compare(a.To, b.To); c != 0 {
		return c
	}
	return a.Port - b.Port
}

func RouteText(r policy.ProjectRoute) string {
	return fmt.Sprintf("%s to %s on port %d", r.From, r.To, r.Port)
}
