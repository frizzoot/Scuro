package cli

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"unicode/utf8"

	"scuro/internal/app"
	"scuro/internal/term"
	"scuro/internal/textsafe"
)

// A person who starts with an existing project often passes Scuro the file
// they already have: a Compose file, a Dockerfile or a Dev Container
// configuration. inputKind recognizes such text files from their name and
// first bytes, so the error names the file type and the step that fits,
// instead of an archive or key error. It only reads the head of the file: it
// runs nothing, follows no include and prints no value from the file.

// inputHead is how much of a file inputKind reads.
const inputHead = 16 << 10

// errHint splits an error into its message and hint for UIErr.
func errHint(err error) (string, string) {
	var h *app.HintError
	if errors.As(err, &h) {
		return h.Msg, h.Hint
	}
	return term.ErrText(err), ""
}

// Kinds of text input that inputKind recognizes.
const (
	kindCompose      = "compose"
	kindDockerfile   = "dockerfile"
	kindDevContainer = "devcontainer"
	kindKubernetes   = "kubernetes"
	kindLibvirt      = "libvirt"
	kindQEMU         = "qemu"
	kindText         = "text"
)

var (
	reComposeServices = regexp.MustCompile(`(?m)^services:\s*$`)
	reDockerFrom      = regexp.MustCompile(`(?mi)^\s*FROM\s+\S+`)
	reKubeKind        = regexp.MustCompile(`(?m)^kind:\s*\S+`)
	reKubeAPI         = regexp.MustCompile(`(?m)^apiVersion:\s*\S+`)
	reQEMU            = regexp.MustCompile(`(?m)(^|\s)(qemu-system-\w+|qemu-kvm|kvm)(\s|$)`)
)

// inputKind names the kind of text file at path, or "" when the file is not
// text (an archive or a disk) or cannot be read.
func inputKind(path string) string {
	// Only a regular file is read. O_NONBLOCK keeps the open of a named pipe
	// with no writer from waiting; such a file is then left alone.
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return ""
	}
	defer f.Close()
	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() {
		return ""
	}
	head := make([]byte, inputHead)
	n, err := io.ReadFull(f, head)
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, io.EOF) {
		return ""
	}
	head = head[:n]
	if n == 0 || bytes.IndexByte(head, 0) >= 0 {
		return ""
	}
	// A cut at the end of the head can split a character.
	if !utf8.Valid(head) && !utf8.Valid(head[:max(0, n-utf8.UTFMax)]) {
		return ""
	}
	base := strings.ToLower(filepath.Base(path))
	text := string(head)
	switch {
	case base == "devcontainer.json" || base == ".devcontainer.json" ||
		(strings.HasPrefix(strings.TrimSpace(text), "{") && (strings.Contains(text, `"forwardPorts"`) ||
			strings.Contains(text, `"postCreateCommand"`) || strings.Contains(text, `"dockerComposeFile"`))):
		return kindDevContainer
	case strings.HasPrefix(base, "compose.") || strings.HasPrefix(base, "docker-compose.") || reComposeServices.MatchString(text):
		return kindCompose
	case reKubeKind.MatchString(text) && reKubeAPI.MatchString(text):
		return kindKubernetes
	case base == "dockerfile" || strings.HasSuffix(base, ".dockerfile") || base == "containerfile" || reDockerFrom.MatchString(text):
		return kindDockerfile
	case strings.Contains(text, "<domain"):
		return kindLibvirt
	case reQEMU.MatchString(text):
		return kindQEMU
	}
	return kindText
}

// inputKindError explains a text file passed to a command that wants
// something else. want is "container" (import-oci) or "disk" (import). It
// returns nil when the file is not a text file.
func inputKindError(path, want string) error {
	kind := inputKind(path)
	name := filepath.Base(path)
	what := map[string]string{"container": "a saved container image", "disk": "a VM disk"}[want]
	switch kind {
	case "":
		return nil
	case kindCompose, kindKubernetes:
		about := map[string]string{kindCompose: "a Compose project", kindKubernetes: "a Kubernetes manifest"}[kind]
		return &app.HintError{Msg: name + " describes " + about + ". Scuro imports one saved container image at a time", Hint: "Save the image of each service: docker save IMAGE -o IMAGE.tar. Then: scuro import-oci IMAGE.tar -name NAME"}
	case kindDockerfile:
		return &app.HintError{Msg: name + " holds container build steps (a Dockerfile). Scuro imports a built image, saved to a file", Hint: "Build and save the image: docker build -t NAME . && docker save NAME -o NAME.tar. Then: scuro import-oci NAME.tar"}
	case kindDevContainer:
		return &app.HintError{Msg: name + " is a Dev Container configuration. Scuro imports its image, not its settings or commands", Hint: "Save the image with docker save IMAGE -o image.tar, then import it with scuro import-oci. Put ports and access in a policy"}
	case kindLibvirt:
		return &app.HintError{Msg: name + " is a libvirt domain description, not " + what, Hint: "Import the VM it describes: scuro import -libvirt " + argQuote(path)}
	case kindQEMU:
		return &app.HintError{Msg: name + " holds a QEMU command line, not " + what, Hint: "Import the VM it describes: scuro import -qemu-file " + argQuote(path)}
	}
	return &app.HintError{Msg: name + " is a text file, not " + what, Hint: ""}
}

// policyInputHint is a hint for a file that failed to load as a policy and is
// a known other kind of file ("" when it is not).
func policyInputHint(path string) string {
	about := map[string]string{
		kindCompose:      "a Compose project",
		kindDockerfile:   "a Dockerfile",
		kindDevContainer: "a Dev Container configuration",
		kindKubernetes:   "a Kubernetes manifest",
		kindLibvirt:      "a libvirt domain description",
		kindQEMU:         "a QEMU command line",
	}[inputKind(path)]
	if about == "" {
		return ""
	}
	return textsafe.Line(filepath.Base(path)) + " is " + about + ", not a Scuro policy. Start a policy with: scuro policy new NAME"
}

// argQuote is path as one shell word, quoted only when it needs to be.
func argQuote(path string) string { return term.ShellWord(path) }
