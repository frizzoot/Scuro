package ociimport

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"scuro/internal/roottar"
	"scuro/internal/workload"
)

// Start at a completed tree. Layer ordering and whiteouts belong to Unpack.
// A second writer can use the same fixture and compare the complete archives.
func preparedRoot(t *testing.T) (string, map[string]Entry) {
	t.Helper()
	root := t.TempDir()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, dir := range []string{"app", "tmp", "etc/scuro", "usr/lib/scuro"} {
		must(os.MkdirAll(filepath.Join(root, dir), 0o755))
	}
	must(os.WriteFile(filepath.Join(root, "app/tool"), []byte("program"), 0o600))
	must(os.Link(filepath.Join(root, "app/tool"), filepath.Join(root, "app/tool-link")))
	must(os.Symlink("tool", filepath.Join(root, "app/current")))
	must(os.WriteFile(filepath.Join(root, "app", strings.Repeat("a", 110)), []byte("long name"), 0o600))

	// Stale metadata must not determine the content, owners or modes of
	// the control files that PrepareTree replaces.
	stale := Entry{UID: 42, GID: 43, Mode: 0o600}
	tool := Entry{UID: 1234, GID: 2345, Mode: 0o750}
	meta := map[string]Entry{
		"app":           {UID: 1234, GID: 2345, Mode: 0o755},
		"app/tool":      tool,
		"app/tool-link": tool,
		"app/current":   {UID: 1234, GID: 2345, Mode: 0o777},
		"tmp":           {Mode: fs.ModeSticky | 0o777},
		"etc/scuro":     stale,
		"usr/lib/scuro": stale,
	}
	for _, name := range []string{"usr/lib/scuro/agent", "etc/scuro/workload.json"} {
		must(os.WriteFile(filepath.Join(root, name), []byte("old"), 0o600))
		meta[name] = stale
	}
	w := &workload.File{Argv: []string{"/app/tool"}, UID: 1234, GID: 2345}
	must(PrepareTree(root, strings.NewReader("guest agent"), w))
	// Make the fixture independent of the host's umask. These are staging
	// permissions only. The archive uses the guest metadata above.
	must(filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.Type()&fs.ModeSymlink != 0 {
			return err
		}
		if d.IsDir() {
			return os.Chmod(path, 0o755)
		}
		return os.Chmod(path, 0o600)
	}))
	return root, meta
}

func TestWriteRootTarPreparedTree(t *testing.T) {
	root, meta := preparedRoot(t)
	var got bytes.Buffer
	if err := WriteRootTar(root, meta, &got); err != nil {
		t.Fatal(err)
	}
	// Include the exact workload bytes. Even a whitespace change in the
	// file changes the contents of the verified filesystem.
	const workload = `{
  "argv": [
    "/app/tool"
  ],
  "uid": 1234,
  "gid": 2345
}
`
	type entry struct {
		name       string
		kind       byte
		mode       int64
		uid, gid   int
		link, body string
	}
	dir := func(name string) entry { return entry{name: name, kind: tar.TypeDir, mode: 0o755} }
	want := []entry{
		dir("."),
		{"app", tar.TypeDir, 0o755, 1234, 2345, "", ""},
		{"app/" + strings.Repeat("a", 110), tar.TypeReg, 0o600, 0, 0, "", "long name"},
		{"app/current", tar.TypeSymlink, 0o777, 1234, 2345, "tool", ""},
		{"app/tool", tar.TypeReg, 0o750, 1234, 2345, "", "program"},
		{"app/tool-link", tar.TypeLink, 0o750, 1234, 2345, "app/tool", ""},
		dir("data"), dir("dev"), dir("etc"),
		{"etc/scuro", tar.TypeDir, 0o700, 0, 0, "", ""},
		{"etc/scuro/workload.json", tar.TypeReg, 0o644, 0, 0, "", workload},
		dir("models"), dir("proc"), dir("run"), dir("scratch"), dir("sys"),
		{"tmp", tar.TypeDir, 0o1777, 0, 0, "", ""},
		dir("usr"), dir("usr/lib"), dir("usr/lib/scuro"),
		{"usr/lib/scuro/agent", tar.TypeReg, 0o755, 0, 0, "", "guest agent"},
		dir("vault"),
	}
	tr := tar.NewReader(bytes.NewReader(got.Bytes()))
	for _, e := range want {
		h, err := tr.Next()
		if err != nil {
			t.Fatalf("reading %s: %v", e.name, err)
		}
		data, err := io.ReadAll(tr)
		if err != nil {
			t.Fatal(err)
		}
		actual := entry{h.Name, h.Typeflag, h.Mode, h.Uid, h.Gid, h.Linkname, string(data)}
		if actual != e {
			t.Fatalf("got %+v, want %+v", actual, e)
		}
		if h.Uname != "" || h.Gname != "" || !h.ModTime.Equal(time.Unix(0, 0)) || !h.AccessTime.IsZero() || !h.ChangeTime.IsZero() {
			t.Errorf("%s: host metadata in header %+v", e.name, h)
		}
		if len(e.name) > 100 && h.Format != tar.FormatPAX {
			t.Errorf("%s: expected a PAX long name, got %v", e.name, h.Format)
		}
	}
	if h, err := tr.Next(); err != io.EOF {
		t.Fatalf("after last entry: header %v, error %v", h, err)
	}
	other, owners := preparedRoot(t)
	when := time.Unix(123456789, 0)
	if err := os.Chtimes(filepath.Join(other, "app/tool"), when, when); err != nil {
		t.Fatal(err)
	}
	var repeat bytes.Buffer
	if err := WriteRootTar(other, owners, &repeat); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got.Bytes(), repeat.Bytes()) {
		t.Fatal("identical guest trees produced different tar bytes")
	}
}

// Compare independent inputs, not a second pass over the OCI writer's bytes.
// The completed filesystem comes in a different order and lacks host files.
func TestRootExportParity(t *testing.T) {
	root, meta := preparedRoot(t)
	var want bytes.Buffer
	if err := WriteRootTar(root, meta, &want); err != nil {
		t.Fatal(err)
	}
	// Recorded before the two writers shared header normalization.
	if got := fmt.Sprintf("%x", sha256.Sum256(want.Bytes())); got != "be58960cd8b9c198ed34b7c9bb5d2875871bddabf3f6650faac773bb193328a1" {
		t.Fatalf("OCI reference bytes changed: %s", got)
	}
	var raw bytes.Buffer
	tw := tar.NewWriter(&raw)
	for _, name := range []string{"./", "tmp/", "app/", "app/tool", "app/tool-link", "app/current", "app/" + strings.Repeat("a", 110)} {
		h := tar.Header{Name: name, Mode: 0o755, Typeflag: tar.TypeDir, ModTime: time.Unix(1234, 0)}
		if m, ok := meta[strings.TrimSuffix(name, "/")]; ok {
			h.Mode, h.Uid, h.Gid = int64(m.Mode.Perm()), m.UID, m.GID
		}
		var body string
		switch name {
		case "tmp/":
			h.Mode = 0o1777
		case "app/tool":
			h.Typeflag, body = tar.TypeReg, "program"
		case "app/tool-link":
			h.Typeflag, h.Linkname = tar.TypeLink, "./app/tool"
		case "app/current":
			h.Typeflag, h.Linkname = tar.TypeSymlink, "tool"
		case "./", "app/":
		default:
			h.Typeflag, h.Mode, body = tar.TypeReg, 0o600, "long name"
		}
		h.Size = int64(len(body))
		if err := tw.WriteHeader(&h); err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(tw, body); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	workload, err := os.ReadFile(filepath.Join(root, "etc/scuro/workload.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, compressed := range []bool{false, true} {
		export := func(ctx context.Context, w io.Writer) (error, error) {
			if !compressed {
				_, err := w.Write(raw.Bytes())
				return err, nil
			}
			gz := gzip.NewWriter(w)
			_, err := gz.Write(raw.Bytes())
			return err, gz.Close()
		}
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		a, err := roottar.Prepare(ctx, t.TempDir(), export, roottar.Controls{Agent: []byte("guest agent"), Workload: workload}, roottar.DefaultLimits())
		cancel()
		if err != nil {
			t.Fatal(err)
		}
		var got bytes.Buffer
		_, err = a.WriteTo(&got)
		a.Close()
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got.Bytes(), want.Bytes()) {
			t.Fatalf("compressed=%t: different PAX bytes %x", compressed, sha256.Sum256(got.Bytes()))
		}
	}
}
