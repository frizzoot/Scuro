package cli

import (
	"archive/tar"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Files people already have are named for what they are, before any
// archive decoding or key lookup.
func TestInputKindNamesFamiliarFiles(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "my files")
	os.Mkdir(dir, 0o755)
	write := func(name, text string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	cases := []struct{ file, text, kind, want string }{
		{"compose.yaml", "services:\n  web:\n    image: local/catalog:v1\n", kindCompose, "Compose project"},
		{"stack.yml", "version: '3'\nservices:\n  db:\n    image: postgres\n", kindCompose, "Compose project"},
		{"Dockerfile", "FROM debian:trixie\nRUN true\n", kindDockerfile, "Dockerfile"},
		{"devcontainer.json", `{"image": "x", "forwardPorts": [8080]}`, kindDevContainer, "Dev Container"},
		{"settings.json", "{\n \"postCreateCommand\": \"make\"\n}", kindDevContainer, "Dev Container"},
		{"deploy.yaml", "apiVersion: apps/v1\nkind: Deployment\n", kindKubernetes, "Kubernetes"},
		{"vm.xml", "<domain type='kvm'><name>x</name></domain>", kindLibvirt, "scuro import -libvirt '"},
		{"start.sh", "#!/bin/sh\nqemu-system-x86_64 -m 2G -drive file=disk.img\n", kindQEMU, "scuro import -qemu-file '"},
		{"sandbox.json", `{"sandbox": {}}`, kindText, "is a text file"},
	}
	for _, c := range cases {
		p := write(c.file, c.text)
		if got := inputKind(p); got != c.kind {
			t.Errorf("%s: kind %q, want %q", c.file, got, c.kind)
		}
		err := inputKindError(p, "container")
		if err == nil {
			t.Errorf("%s: no error", c.file)
			continue
		}
		msg, hint := errHint(err)
		if !strings.Contains(msg+" "+hint, c.want) {
			t.Errorf("%s: %q / %q lacks %q", c.file, msg, hint, c.want)
		}
		// The command in a hint keeps the whole path, quoted for the shell.
		if (c.kind == kindLibvirt || c.kind == kindQEMU) && !strings.HasSuffix(hint, " '"+p+"'") {
			t.Errorf("%s: hint %q does not end in the quoted path", c.file, hint)
		}
	}
	if got := argQuote("vm.xml"); got != "vm.xml" {
		t.Errorf("plain path quoted: %s", got)
	}
	if got := argQuote("it's.xml"); got != `'it'\''s.xml'` {
		t.Errorf("quote in a path: %s", got)
	}
	// An archive or a disk is not text: the caller keeps its own error.
	f, err := os.Create(filepath.Join(dir, "image.tar"))
	if err != nil {
		t.Fatal(err)
	}
	tw := tar.NewWriter(f)
	tw.WriteHeader(&tar.Header{Name: "index.json", Mode: 0o644, Size: 2})
	tw.Write([]byte("{}"))
	tw.Close()
	f.Close()
	for _, p := range []string{filepath.Join(dir, "image.tar"), write("disk.raw", "\x00\x00\x00\x00"), filepath.Join(dir, "missing")} {
		if err := inputKindError(p, "disk"); err != nil {
			t.Errorf("%s: %v", p, err)
		}
	}
	if h := policyInputHint(filepath.Join(dir, "devcontainer.json")); !strings.Contains(h, "not a Scuro policy") {
		t.Errorf("policy hint: %q", h)
	}
	if h := policyInputHint(filepath.Join(dir, "sandbox.json")); h != "" {
		t.Errorf("unknown JSON gets a hint: %q", h)
	}
}
