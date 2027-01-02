package cli

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"scuro/internal/imagesig"
)

func TestLocalKeyStatus(t *testing.T) {
	dir, store := t.TempDir(), t.TempDir()
	pub, priv, err := imagesig.Generate()
	if err != nil {
		t.Fatal(err)
	}
	other, _, err := imagesig.Generate()
	if err != nil {
		t.Fatal(err)
	}
	write := func(dir, file, data string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, file), []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	read := func(name, state, next string, trusted bool) localSigner {
		t.Helper()
		s, err := inspectSigner(dir, filepath.Join(dir, pubFile), store, "alex", name, false)
		if err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		got := map[string]any{}
		if s.writeStatus(name, true, &out, io.Discard) != 0 || json.Unmarshal(out.Bytes(), &got) != nil ||
			got["name"] != name || got["state"] != state || got["next_command"] != next || got["trusted_for_name"] != trusted ||
			got["schema_version"] != float64(1) || strings.Contains(out.String(), strings.TrimSpace(string(priv))) {
			t.Fatalf("want %s, got %s", state, out.String())
		}
		return s
	}
	read("base", "missing", "scuro image keygen", false)
	write(dir, pubFile, string(pub))
	read("base", "missing_private", "", false)
	write(dir, keyFile, "bad private key")
	read("base", "invalid_private", "", false)
	write(dir, keyFile, string(priv))
	write(dir, pubFile, string(priv))
	read("base", "invalid_public", "", false)
	write(dir, pubFile, string(other))
	read("base", "mismatch", "", false)
	write(dir, "custom.pub", string(other))
	custom, err := inspectSigner(dir, filepath.Join(dir, "custom.pub"), store, "alex", "", false)
	if err != nil {
		t.Fatal(err)
	}
	if err := custom.enroll([]string{"base"}, true, false, io.Discard, io.Discard); err == nil || strings.Contains(err.Error(), pubFile) || !strings.Contains(err.Error(), keyFile) {
		t.Fatalf("misleading advice for -key custom.pub: %v", err)
	}
	write(dir, pubFile, string(pub)+"usage volume\n")
	read("base", "restricted", "", false)
	write(dir, pubFile, string(pub)+"scope local-*\n")
	read("base", "restricted", "", false)
	write(dir, pubFile, string(pub))
	write(store, "volume.pub", string(pub)+"usage volume\n")
	write(store, "publisher.pub", string(other)+"scope base\n")
	s := read("base", "untrusted", "scuro image trust-local -scope base", false)
	var out bytes.Buffer
	scopes := []string{"base", "local-*"}
	if err := s.enroll(scopes, true, false, &out, io.Discard); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{s.id, "local-alex.pub", "scope base local-*", "trusts another key"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("review missing %q: %s", want, out.String())
		}
	}
	if err := s.enroll(scopes, false, true, io.Discard, io.Discard); err == nil {
		t.Error("untrusted check succeeded")
	}
	if err := s.enroll(scopes, false, false, io.Discard, io.Discard); err == nil || !strings.Contains(err.Error(), "terminal") {
		t.Errorf("noninteractive enrollment: %v", err)
	}
	if _, err := os.Lstat(s.destination); !os.IsNotExist(err) {
		t.Fatalf("unexpected file: %v", err)
	}
	write(store, "local-alex.pub", string(other)+"scope other\n")
	s = read("base", "conflict", "", false)
	if err := s.enroll(scopes, true, false, io.Discard, io.Discard); err == nil {
		t.Error("did not flag occupied destination")
	}
	// The file of this account can get more names for the same key.
	write(store, "local-alex.pub", string(pub)+"scope tools\n")
	s = read("base", "untrusted", "scuro image trust-local -scope base", false)
	out.Reset()
	if err := s.enroll(scopes, true, false, &out, io.Discard); err != nil || !strings.Contains(out.String(), "scope tools base local-*") {
		t.Fatalf("more names: %v, %s", err, out.String())
	}
	out.Reset()
	if err := s.enroll([]string{"tools"}, false, false, &out, io.Discard); err != nil || !strings.Contains(out.String(), "Nothing was changed") {
		t.Fatalf("the same names: %v, %s", err, out.String())
	}
	write(store, "local-alex.pub", string(other)+"scope other\n")
	write(store, "one.pub", string(pub)+"scope local-*\n")
	write(store, "two.pub", string(pub)+"scope base\n")
	read("local-app", "ready", "", true)
	s = read("base", "ready", "", true)
	if err := s.enroll(scopes, false, true, io.Discard, io.Discard); err != nil {
		t.Fatal(err)
	}
	read("debian", "conflict", "", false)
	write(store, "archive.pub", string(pub))
	s = read("debian", "ready", "", true)
	out.Reset()
	if err := s.enroll(scopes, false, false, &out, io.Discard); err != nil || !strings.Contains(out.String(), "all names") {
		t.Fatalf("existing broad trust: %v, %s", err, out.String())
	}
	if err := os.Remove(filepath.Join(dir, pubFile)); err != nil {
		t.Fatal(err)
	}
	read("base", "missing_public", "", true)
}

func TestLocalKeyConfirmation(t *testing.T) {
	for _, reply := range []string{"n\n", "\n", ""} {
		err := confirmLocalKey(strings.NewReader(reply), io.Discard, true)
		if err == nil || !strings.Contains(err.Error(), "cancelled") {
			t.Errorf("reply %q: expected cancellation, got %v", reply, err)
		}
	}
	if err := confirmLocalKey(strings.NewReader("yes\n"), io.Discard, true); err != nil {
		t.Fatal(err)
	}
	if err := confirmLocalKey(strings.NewReader("yes\n"), io.Discard, false); err == nil || !strings.Contains(err.Error(), "terminal") {
		t.Errorf("piped confirmation: %v", err)
	}
}

func TestLocalKeyStoreErrors(t *testing.T) {
	dir, store := t.TempDir(), t.TempDir()
	check := func(path string) {
		t.Helper()
		if _, err := inspectSigner(dir, filepath.Join(dir, pubFile), path, "alex", "base", false); err == nil || !strings.Contains(err.Error(), "trusted image keys") {
			t.Fatalf("expected a trust store error, got %v", err)
		}
	}
	check(filepath.Join(store, "missing"))
	if err := os.WriteFile(filepath.Join(store, "broken.pub"), []byte("bad publisher"), 0o644); err != nil {
		t.Fatal(err)
	}
	check(store)
	if err := os.WriteFile(filepath.Join(dir, keyFile), []byte("bad private key"), 0o600); err != nil {
		t.Fatal(err)
	}
	check(store)
}

func TestLocalKeyFlags(t *testing.T) {
	for _, arg := range []string{"-h", "-unknown"} {
		var stderr bytes.Buffer
		rc := imagesCmd([]string{"key-status", arg}, io.Discard, &stderr)
		if rc != 2 || strings.Count(stderr.String(), "Usage:") != 1 {
			t.Errorf("key-status %s: exit %d, %s", arg, rc, stderr.String())
		}
	}
	for _, scope := range []string{"", "*", "base local-*", "base*extra"} {
		var stderr bytes.Buffer
		if rc := imagesCmd([]string{"trust-local", "-scope", scope, "-dry-run"}, io.Discard, &stderr); rc != 1 || !strings.Contains(stderr.String(), "scope") {
			t.Errorf("scope %q: exit %d, %s", scope, rc, stderr.String())
		}
	}
	for _, args := range [][]string{{"key-status"}, {"key-status", "-name", "bad;name"}, {"trust-local"}, {"trust-local", "-scope", "base", "-check", "-dry-run"}, {"trust-local", "-scope", "base", "-y"}} {
		if rc := imagesCmd(args, io.Discard, io.Discard); rc != 2 {
			t.Errorf("%q exit %d", args, rc)
		}
	}
}
