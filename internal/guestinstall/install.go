//go:build linux

// Package guestinstall puts the Scuro agent into an existing Linux system
// (an imported VM disk) so Scuro can manage it. It adds files and edits none:
// the OS keeps its own kernel, init and packages, and Remove takes the agent
// out again using a list the installer wrote.
//
// The same code runs two ways: inside the guest (root "/"), or on the host
// against the guest's root file system mounted somewhere (root DIR). All file
// access goes through os.Root, so a symlink in the image cannot send a write
// anywhere else.
package guestinstall

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path"
	"slices"
	"strings"
)

// Options controls an install.
type Options struct {
	Root  string // directory holding the guest's root file system; "/" for the running system
	Agent string // path of the static scuro-agent binary to copy in
	Init  Init   // "" detects it
	// Config is the text for /etc/scuro/agent.conf (scuro.* settings), for a
	// VM that is not started with them from the host. May be empty.
	Config string
	DryRun bool
}

// Report says what an install or remove did (or would do).
type Report struct {
	Target   Target
	Files    []string // created, as absolute paths in the guest
	Notes    []string
	Warnings []string
}

type manifest struct {
	Version int      `json:"version"`
	Init    Init     `json:"init"`
	SHA256  string   `json:"agent_sha256"`
	Files   []string `json:"files"`
	Links   []string `json:"links"`
	Dirs    []string `json:"dirs"`
}

// ValidateConfig checks agent.conf text: only scuro.* settings and comments.
func ValidateConfig(s string) error {
	if len(s) > 4096 {
		return errors.New("config is too long")
	}
	for _, line := range strings.Split(s, "\n") {
		line, _, _ = strings.Cut(line, "#")
		for _, tok := range strings.Fields(line) {
			if !strings.HasPrefix(tok, "scuro.") || strings.ContainsAny(tok, "\x00\"'\\") {
				return fmt.Errorf("config: %q is not a scuro.* setting", tok)
			}
		}
	}
	return nil
}

func live(root string) bool { return path.Clean(root) == "/" }

// Install adds the agent. It is safe to run again (it upgrades) and leaves
// nothing half done: if a step fails, what it made is removed again. An
// earlier install stays, with its list, so it can be upgraded or removed.
func Install(o Options) (*Report, error) {
	if err := ValidateConfig(o.Config); err != nil {
		return nil, err
	}
	arch, bin, err := checkAgent(o.Agent)
	if err != nil {
		return nil, err
	}
	f, err := openFS(o.Root)
	if err != nil {
		return nil, err
	}
	defer f.close()
	t, err := detect(f)
	if err != nil {
		return nil, err
	}
	rep := &Report{Target: t}
	if t.Arch != "" && t.Arch != arch {
		return rep, fmt.Errorf("this system is %s but the agent is built for %s", t.Arch, arch)
	}
	if o.Init != "" {
		t.Init = o.Init
		rep.Target.Init = o.Init
	}
	prev, err := readManifest(f)
	if err != nil {
		return rep, err
	}
	owned := map[string]bool{}
	if prev != nil {
		for _, n := range append(append([]string{}, prev.Files...), prev.Links...) {
			owned[n] = true
		}
	}
	p := planFor(t.Init, f.isDir, o.Config)
	rep.Notes = append(rep.Notes, p.notes...)
	all := append([]file{{binPath, 0o755, string(bin)}}, p.files...)
	for _, fl := range all {
		if f.lexists(fl.name) && !owned[fl.name] {
			return rep, fmt.Errorf("/%s already exists and was not put there by Scuro. Move it away first", fl.name)
		}
		rep.Files = append(rep.Files, "/"+fl.name)
	}
	for _, l := range p.links {
		if f.lexists(l.name) && !owned[l.name] {
			return rep, fmt.Errorf("/%s already exists and was not put there by Scuro. Move it away first", l.name)
		}
		rep.Files = append(rep.Files, "/"+l.name)
	}
	sum := sha256.Sum256(bin)
	m := &manifest{Version: 1, Init: t.Init, SHA256: hex.EncodeToString(sum[:])}
	if t.SELinux && !live(o.Root) {
		rep.Warnings = append(rep.Warnings, "SELinux is on in this image: the first boot relabels the disk, which takes a while")
	}
	if o.DryRun {
		return rep, nil
	}

	// Everything is written beside its final place first, so a disk that fills
	// up leaves an earlier install as it was.
	var staged []string
	fail := func(err error) (*Report, error) {
		for _, n := range staged {
			f.unstage(n)
		}
		if prev == nil {
			removeListed(f, m)
			return rep, err
		}
		// The earlier install stays, and its list with it.
		for _, n := range append(append([]string{}, m.Links...), m.Files...) {
			if !owned[n] {
				f.remove(n)
			}
		}
		removeDirs(f, m.Dirs)
		if slices.Contains(m.Files, binPath) {
			prev.SHA256 = m.SHA256
			err = errors.Join(err, writeManifest(f, prev))
		}
		return rep, err
	}
	for _, fl := range all {
		made, err := f.mkdirAll(path.Dir(fl.name))
		m.Dirs = append(m.Dirs, made...)
		if err != nil {
			return fail(err)
		}
		if err := f.stage(fl.name, []byte(fl.data), fl.mode); err != nil {
			return fail(err)
		}
		staged = append(staged, fl.name)
	}
	for _, l := range p.links {
		made, err := f.mkdirAll(path.Dir(l.name))
		m.Dirs = append(m.Dirs, made...)
		if err != nil {
			return fail(err)
		}
		if err := f.stageLink(l.target, l.name); err != nil {
			return fail(err)
		}
		staged = append(staged, l.name)
	}
	for _, fl := range all {
		if err := f.place(fl.name, owned[fl.name]); err != nil {
			return fail(err)
		}
		m.Files = append(m.Files, fl.name)
	}
	for _, l := range p.links {
		if err := f.place(l.name, owned[l.name]); err != nil {
			return fail(err)
		}
		m.Links = append(m.Links, l.name)
	}
	if t.SELinux && !live(o.Root) && !f.lexists(relabelPath) {
		if err := f.writeFile(relabelPath, nil, 0o644, false); err == nil {
			m.Files = append(m.Files, relabelPath)
		}
	}
	var obsolete []string
	if prev != nil {
		// The settings and the request to relabel outlast an install that does
		// not write them again.
		for _, n := range []string{confPath, relabelPath} {
			if owned[n] && !slices.Contains(m.Files, n) && f.lexists(n) {
				m.Files = append(m.Files, n)
				if n == confPath {
					rep.Notes = append(rep.Notes, "/"+confPath+" stays as it was")
				}
			}
		}
		for n := range owned {
			if !slices.Contains(m.Files, n) && !slices.Contains(m.Links, n) {
				obsolete = append(obsolete, n)
			}
		}
		// The manifest keeps the directories it made even on an upgrade.
		m.Dirs = unique(append(prev.Dirs, m.Dirs...))
	}
	// The list is written first, with the obsolete files on it. Without it the
	// earlier install stays, and it needs them.
	files := m.Files
	m.Files = append(slices.Clone(files), obsolete...)
	if err := writeManifest(f, m); err != nil {
		m.Files = files
		return fail(err)
	}
	for _, n := range obsolete {
		if err := f.remove(n); err != nil {
			files = append(files, n) // still there, so still on the list
			rep.Warnings = append(rep.Warnings, "could not remove /"+n+" of the earlier install: "+err.Error())
		} else if dir := path.Dir(n); slices.Contains(prev.Dirs, dir) {
			f.remove(dir) // fails, harmlessly, when something else is in it
		}
	}
	if m.Files = files; len(obsolete) > 0 {
		if err := writeManifest(f, m); err != nil {
			rep.Warnings = append(rep.Warnings, "could not take the removed files off the list of the install: "+err.Error())
		}
	}
	if live(o.Root) {
		rep.Warnings = append(rep.Warnings, liveStart(t)...)
	}
	return rep, nil
}

// Remove takes out everything Install made, using its list. It leaves the
// rest of the OS alone and is safe to run when nothing is installed.
func Remove(root string, dryRun bool) (*Report, error) {
	f, err := openFS(root)
	if err != nil {
		return nil, err
	}
	defer f.close()
	m, err := readManifest(f)
	if err != nil {
		return nil, err
	}
	if m == nil {
		return &Report{}, errors.New("the Scuro agent is not installed here")
	}
	rep := &Report{}
	for _, n := range append(append([]string{}, m.Links...), m.Files...) {
		rep.Files = append(rep.Files, "/"+n)
	}
	if dryRun {
		return rep, nil
	}
	if live(root) {
		liveStop(m.Init)
	}
	removeListed(f, m)
	if live(root) && m.Init == Systemd {
		exec.Command("systemctl", "daemon-reload").Run()
	}
	return rep, nil
}

// Status says whether the agent is installed, and its init and checksum.
func Status(root string) (*Report, string, error) {
	f, err := openFS(root)
	if err != nil {
		return nil, "", err
	}
	defer f.close()
	t, err := detect(f)
	if err != nil {
		return nil, "", err
	}
	rep := &Report{Target: t}
	m, err := readManifest(f)
	if err != nil || m == nil {
		return rep, "", err
	}
	for _, n := range append(append([]string{}, m.Links...), m.Files...) {
		rep.Files = append(rep.Files, "/"+n)
	}
	return rep, m.SHA256, nil
}

func removeListed(f *fsroot, m *manifest) {
	for _, n := range m.Links {
		f.remove(n)
	}
	for _, n := range m.Files {
		f.remove(n)
	}
	f.remove(manifestPath)
	removeDirs(f, m.Dirs)
}

func removeDirs(f *fsroot, dirs []string) {
	for i := len(dirs) - 1; i >= 0; i-- {
		f.remove(dirs[i]) // fails, harmlessly, if the OS or the user put something in it
	}
}

func readManifest(f *fsroot) (*manifest, error) {
	b, err := f.readFile(manifestPath, 1<<20)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var m manifest
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, fmt.Errorf("/%s is damaged: %w", manifestPath, err)
	}
	for _, n := range append(append(append([]string{}, m.Files...), m.Links...), m.Dirs...) {
		if _, err := clean(n); err != nil {
			return nil, fmt.Errorf("/%s lists a bad path", manifestPath)
		}
	}
	if sum, err := hex.DecodeString(m.SHA256); err != nil || len(sum) != sha256.Size {
		return nil, fmt.Errorf("/%s has no valid checksum of the agent", manifestPath)
	}
	return &m, nil
}

func writeManifest(f *fsroot, m *manifest) error {
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return f.writeFile(manifestPath, append(b, '\n'), 0o644, true)
}

func unique(s []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, v := range s {
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}

// liveStart tells the running init about the new service. Failures are
// warnings: the files are in place and the next boot starts the agent.
func liveStart(t Target) []string {
	var w []string
	run := func(name string, a ...string) {
		if out, err := exec.Command(name, a...).CombinedOutput(); err != nil {
			w = append(w, fmt.Sprintf("%s %s failed: %s", name, strings.Join(a, " "), strings.TrimSpace(string(out))))
		}
	}
	if t.SELinux {
		if _, err := exec.LookPath("restorecon"); err == nil {
			run("restorecon", "-R", "/opt/scuro", "/etc/scuro", "/etc/systemd/system/scuro-agent.service")
		}
	}
	switch t.Init {
	case Systemd:
		run("systemctl", "daemon-reload")
		run("systemctl", "start", "scuro-agent")
	case OpenRC:
		run("rc-service", "scuro-agent", "start")
	}
	return w
}

func liveStop(i Init) {
	switch i {
	case Systemd:
		exec.Command("systemctl", "stop", "scuro-agent").Run()
	case OpenRC:
		exec.Command("rc-service", "scuro-agent", "stop").Run()
	}
}
