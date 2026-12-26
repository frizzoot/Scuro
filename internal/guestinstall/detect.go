//go:build linux

package guestinstall

import (
	"bufio"
	"bytes"
	"debug/elf"
	"errors"
	"fmt"
	"os"
	"strings"
)

// Init is the guest's service manager.
type Init string

const (
	Systemd Init = "systemd"
	OpenRC  Init = "openrc"
	Runit   Init = "runit"
	SysV    Init = "sysv"
	NoInit  Init = "none" // install the files only; the user starts the agent
)

// Target describes the system the agent is being installed into.
type Target struct {
	OS      string // PRETTY_NAME, or the ID
	ID      string
	Init    Init
	Arch    string // "amd64", "arm64", or "" if it could not be told
	SELinux bool
}

func parseOSRelease(b []byte) map[string]string {
	out := map[string]string{}
	s := bufio.NewScanner(bytes.NewReader(b))
	for s.Scan() {
		k, v, ok := strings.Cut(strings.TrimSpace(s.Text()), "=")
		if ok && !strings.HasPrefix(k, "#") {
			out[k] = strings.Trim(v, `"'`)
		}
	}
	return out
}

// Detect looks at a root file system and says what it is. It only reads.
func detect(f *fsroot) (Target, error) {
	var t Target
	var rel []byte
	for _, p := range []string{"etc/os-release", "usr/lib/os-release"} {
		if b, err := f.readFile(p, 8<<10); err == nil {
			rel = b
			break
		}
	}
	if rel == nil {
		return t, errors.New("this does not look like a Linux root file system (no /etc/os-release)")
	}
	m := parseOSRelease(rel)
	t.ID = m["ID"]
	t.OS = m["PRETTY_NAME"]
	if t.OS == "" {
		t.OS = t.ID
	}
	if t.ID == "nixos" {
		return t, errors.New("NixOS keeps services in its own configuration. Add the agent there instead")
	}
	switch {
	case f.isDir("usr/lib/systemd/system") || f.isDir("lib/systemd/system"):
		t.Init = Systemd
	case f.lexists("sbin/openrc-run") || f.lexists("usr/sbin/openrc-run"):
		t.Init = OpenRC
	case f.isDir("etc/sv") && f.isDir("etc/runit"):
		t.Init = Runit
	case f.isDir("etc/init.d"):
		t.Init = SysV
	default:
		t.Init = NoInit
	}
	for _, p := range []string{"usr/bin/env", "bin/sh", "usr/bin/sh", "sbin/init", "bin/busybox", "usr/bin/busybox"} {
		if a := archOf(f, p); a != "" {
			t.Arch = a
			break
		}
	}
	if b, err := f.readFile("etc/selinux/config", 4<<10); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			if v, ok := strings.CutPrefix(strings.TrimSpace(l), "SELINUX="); ok && v != "disabled" {
				t.SELinux = true
			}
		}
	}
	return t, nil
}

func archOf(f *fsroot, name string) string {
	h, err := f.r.Open(name)
	if err != nil {
		return ""
	}
	defer h.Close()
	e, err := elf.NewFile(h)
	if err != nil {
		return ""
	}
	return machineName(e.Machine)
}

func machineName(m elf.Machine) string {
	switch m {
	case elf.EM_X86_64:
		return "amd64"
	case elf.EM_AARCH64:
		return "arm64"
	}
	return ""
}

// checkAgent reads the agent binary and returns its architecture. The agent
// must be a static executable: the guest's libraries are not trusted to be
// there, and a dynamic loader would be one more thing it depends on.
func checkAgent(p string) (arch string, data []byte, err error) {
	data, err = os.ReadFile(p)
	if err != nil {
		return "", nil, err
	}
	e, err := elf.NewFile(bytes.NewReader(data))
	if err != nil {
		return "", nil, fmt.Errorf("%s is not a Linux program: %w", p, err)
	}
	defer e.Close()
	for _, pr := range e.Progs {
		if pr.Type == elf.PT_INTERP {
			return "", nil, fmt.Errorf("%s is not a static program. Build it with `make build`", p)
		}
	}
	arch = machineName(e.Machine)
	if arch == "" {
		return "", nil, fmt.Errorf("%s is built for an architecture Scuro does not support", p)
	}
	return arch, data, nil
}
