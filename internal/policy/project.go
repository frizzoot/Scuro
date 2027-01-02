package policy

import (
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Project is a group of members and a record of the access their policies
// give. A check compares the policies with the record. The record grants
// nothing: each VM's own policy is what the router enforces.
type Project struct {
	Version int             `json:"version"`
	Members []ProjectMember `json:"members"`
	// Routes lists every route that the members' policies open, including
	// routes to VMs outside the project and to VMs on paired hosts.
	Routes []ProjectRoute `json:"routes"`
	// HostExec lists the members whose policies allow host commands.
	HostExec []string `json:"host_exec"`
}

// ProjectMember is a VM on this host, or, with File, a policy file in the
// project directory.
type ProjectMember struct {
	Name string `json:"name"`
	File string `json:"file,omitempty"`
}

// ProjectRoute is one route as a route check shows it. An end outside the
// project is a VM name, NAME.PEER for a VM on a paired host, or PEER/NAME
// for a caller on a paired host.
type ProjectRoute struct {
	From string `json:"from"`
	To   string `json:"to"`
	Port int    `json:"port"`
}

const (
	MaxProjectMembers = 64
	MaxProjectRoutes  = 1024
)

// ProjectFile is the name of a project's file in its directory.
const ProjectFile = "scuro.json"

func ParseProject(data []byte) (*Project, error) {
	var p Project
	if err := decodeDocument(data, &p); err != nil {
		return nil, err
	}
	if p.Version != 1 {
		return nil, errors.New("use project version 1")
	}
	if p.Members == nil {
		return nil, errors.New("list the members, or [] for none")
	}
	if len(p.Members) > MaxProjectMembers {
		return nil, fmt.Errorf("list up to %d members", MaxProjectMembers)
	}
	if len(p.Routes) > MaxProjectRoutes {
		return nil, fmt.Errorf("list up to %d routes", MaxProjectRoutes)
	}
	names, files := map[string]bool{}, map[string]bool{}
	for _, m := range p.Members {
		if !ValidName(m.Name) || m.Name == PeerHost || names[m.Name] {
			return nil, fmt.Errorf("invalid or repeated member name %q", m.Name)
		}
		if m.File != "" {
			if !ValidProjectPath(m.File) || m.File == ProjectFile || files[m.File] {
				return nil, fmt.Errorf("invalid or repeated policy file %q. Use a path in the project directory", m.File)
			}
			files[m.File] = true
		}
		names[m.Name] = true
	}
	seen := map[ProjectRoute]bool{}
	for _, r := range p.Routes {
		if !validEnd(r.From) || !validEnd(r.To) || r.From == r.To || !validPort(r.Port) || (!names[r.From] && !names[r.To]) {
			return nil, fmt.Errorf("invalid route %q to %q on port %d. One end must be a member, and the port is 1 to 65535", r.From, r.To, r.Port)
		}
		if seen[r] {
			return nil, fmt.Errorf("repeated route %s to %s on port %d", r.From, r.To, r.Port)
		}
		seen[r] = true
	}
	hosts := map[string]bool{}
	for _, n := range p.HostExec {
		if !names[n] || hosts[n] {
			return nil, fmt.Errorf("unknown or repeated member %q in host_exec", n)
		}
		hosts[n] = true
	}
	if p.Routes == nil {
		p.Routes = []ProjectRoute{}
	}
	if p.HostExec == nil {
		p.HostExec = []string{}
	}
	return &p, nil
}

// validEnd is a VM name or the name of a VM on a paired host.
func validEnd(s string) bool {
	return (ValidName(s) && s != PeerHost) || RemoteEnd(s)
}

func ValidProjectPath(path string) bool {
	return path != "." && fs.ValidPath(path) && utf8.ValidString(path) && !strings.Contains(path, "\\") && strings.IndexFunc(path, unicode.IsControl) < 0
}

// RemoteEnd reports whether s names a VM on a paired host as a route
// check shows it: NAME.PEER for a route out, PEER/NAME for a caller.
func RemoteEnd(s string) bool {
	if _, _, ok := SplitRemoteName(s); ok {
		return true
	}
	_, _, ok := SplitRemoteFrom(s)
	return ok
}
