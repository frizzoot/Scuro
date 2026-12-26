// Package arch says which computers a signed file is for.
//
// The manifest of an image and the boot record of a vault have an optional
// field "architecture". Only a file for 64-bit ARM has it. A file for x86-64
// stays as v0.1.0-alpha.1 writes it, and that version refuses a file with a
// field that it does not know.
package arch

import (
	"fmt"
	"runtime"
)

const (
	amd64 = "amd64"
	arm64 = "arm64"
)

// host is the architecture of this computer. A program for another one would
// not run here. Tests change it.
var host = runtime.GOARCH

// Host is the architecture of this computer as Go and Debian name it.
func Host() string { return host }

// Field is the value of the field in a file that is made for this computer.
func Field() string {
	if host == amd64 {
		return ""
	}
	return host
}

// Check refuses a file for computers of another architecture. field is what
// the file has, and what names the file in the error.
func Check(what, field string) error {
	switch {
	case field == Field():
		return nil
	case field != "" && field != arm64:
		return fmt.Errorf("%s has an unknown architecture: %q", what, field)
	}
	return fmt.Errorf("%s is for %s, and this host is %s", what, name(field), name(Field()))
}

func name(field string) string {
	switch field {
	case "":
		return "an x86-64 computer"
	case arm64:
		return "an ARM computer"
	}
	return field
}

// SetHost makes this computer one of another architecture until the function
// that it returns is called. Only tests use it.
func SetHost(goarch string) (restore func()) {
	old := host
	host = goarch
	return func() { host = old }
}
