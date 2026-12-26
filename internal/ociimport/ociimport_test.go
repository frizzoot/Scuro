package ociimport

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type ent struct {
	name, link string
	typ        byte
	mode       int64
	data       string
}

func f(name, data string) ent  { return ent{name: name, typ: tar.TypeReg, mode: 0o644, data: data} }
func d(name string) ent        { return ent{name: name, typ: tar.TypeDir, mode: 0o755} }
func sym(name, to string) ent  { return ent{name: name, typ: tar.TypeSymlink, link: to, mode: 0o777} }
func hard(name, to string) ent { return ent{name: name, typ: tar.TypeLink, link: to, mode: 0o644} }
func mk(e ent, mode int64) ent { e.mode = mode; return e }
func sha(b []byte) string      { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }
func tarOf(t *testing.T, es ...ent) []byte {
	t.Helper()
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	for _, e := range es {
		h := &tar.Header{Name: e.name, Typeflag: e.typ, Mode: e.mode, Linkname: e.link, Size: int64(len(e.data))}
		if e.typ != tar.TypeReg {
			h.Size = 0
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if e.typ == tar.TypeReg {
			tw.Write([]byte(e.data))
		}
	}
	tw.Close()
	return b.Bytes()
}

func gz(b []byte) []byte {
	var o bytes.Buffer
	w := gzip.NewWriter(&o)
	w.Write(b)
	w.Close()
	return o.Bytes()
}

// dockerSave writes a docker-save style archive with the given layers (each a
// list of entries), optionally with wrong diff IDs.
func dockerSave(t *testing.T, cfg map[string]any, badDiff bool, layers ...[]ent) string {
	t.Helper()
	var diffs, names []string
	files := map[string][]byte{}
	for i, l := range layers {
		raw := tarOf(t, l...)
		id := sha(raw)
		if badDiff {
			id = strings.Repeat("0", 64)
		}
		diffs = append(diffs, "sha256:"+id)
		n := fmt.Sprintf("l%d/layer.tar", i)
		names = append(names, n)
		if i%2 == 1 {
			files[n] = gz(raw) // mix gzip and plain layers
		} else {
			files[n] = raw
		}
	}
	cfg["rootfs"] = map[string]any{"type": "layers", "diff_ids": diffs}
	if cfg["architecture"] == nil {
		cfg["architecture"] = "amd64"
		cfg["os"] = "linux"
	}
	cj, _ := json.Marshal(cfg)
	files["cfg.json"] = cj
	mj, _ := json.Marshal([]map[string]any{{"Config": "cfg.json", "RepoTags": []string{"demo:1"}, "Layers": names}})
	files["manifest.json"] = mj
	return writeArchive(t, files)
}

func writeArchive(t *testing.T, files map[string][]byte) string {
	t.Helper()
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	for n, data := range files {
		tw.WriteHeader(&tar.Header{Name: n, Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(data))})
		tw.Write(data)
	}
	tw.Close()
	p := filepath.Join(t.TempDir(), "image.tar")
	if err := os.WriteFile(p, b.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func unpack(t *testing.T, archive string, lim Limits) (string, *Stats, error) {
	t.Helper()
	img, err := Open(archive, lim)
	if err != nil {
		return "", nil, err
	}
	dest := filepath.Join(t.TempDir(), "root")
	os.Mkdir(dest, 0o755)
	st, err := img.Unpack(dest, lim)
	return dest, st, err
}

func exists(dir, rel string) bool {
	_, err := os.Lstat(filepath.Join(dir, rel))
	return err == nil
}

func TestUnpackLayersAndWhiteouts(t *testing.T) {
	a := dockerSave(t, map[string]any{}, false,
		[]ent{d("etc/"), f("etc/a", "A"), f("etc/gone", "x"), d("opt/"), f("opt/old", "o"), f("setuid", "s"), d("ro/"), f("ro/file", "r")},
		[]ent{f("etc/.wh.gone", ""), f("opt/.wh..wh..opq", ""), f("opt/new", "n"), f("etc/a", "A2")})
	dir, st, err := unpack(t, a, DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "etc/a")); string(b) != "A2" {
		t.Errorf("upper layer should win: %q", b)
	}
	if exists(dir, "etc/gone") || exists(dir, "opt/old") {
		t.Error("whiteout or opaque marker did not remove files")
	}
	if !exists(dir, "opt/new") || exists(dir, "etc/.wh.gone") {
		t.Error("new file missing or a whiteout marker was written out")
	}
	if st.Files < 4 {
		t.Errorf("stats: %+v", st)
	}
}

func TestSetuidDroppedAndDirModes(t *testing.T) {
	a := dockerSave(t, map[string]any{}, false,
		[]ent{mk(d("ro/"), 0o555), f("ro/file", "r"), mk(f("su", "s"), 0o4755), mk(ent{name: "tmp/", typ: tar.TypeDir}, 0o1777)})
	dir, st, err := unpack(t, a, DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	fi, _ := os.Stat(filepath.Join(dir, "su"))
	if fi.Mode()&os.ModeSetuid != 0 || fi.Mode().Perm() != 0o755 || st.DroppedSetuid != 1 {
		t.Errorf("setuid not dropped: %v %+v", fi.Mode(), st)
	}
	fi, _ = os.Stat(filepath.Join(dir, "ro"))
	if fi.Mode().Perm() != 0o555 {
		t.Errorf("read-only dir mode %v", fi.Mode())
	}
	fi, _ = os.Stat(filepath.Join(dir, "tmp"))
	if fi.Mode()&os.ModeSticky == 0 {
		t.Errorf("sticky bit lost: %v", fi.Mode())
	}
	os.Chmod(filepath.Join(dir, "ro"), 0o755)
}

func TestHostileArchives(t *testing.T) {
	cases := map[string][]ent{
		"whiteout parent":    {f(".wh...", "")},
		"whiteout root":      {f(".wh..", "")},
		"whiteout empty":     {f(".wh.", "")},
		"whiteout deep":      {d("a/"), f("a/.wh...", "")},
		"dotdot":             {f("../escape", "x")},
		"dotdot deep":        {d("a/"), f("a/../../escape", "x")},
		"symlink then write": {sym("a", "/tmp"), f("a/pwned", "x")},
		"symlink dir parent": {sym("a", ".."), f("a/b", "x")},
		"hardlink outside":   {hard("h", "../../etc/passwd")},
		"hardlink missing":   {hard("h", "nothing")},
		"hardlink to dir":    {d("dir/"), hard("h", "dir")},
		"file under file":    {f("a", "x"), f("a/b", "y")},
	}
	for name, es := range cases {
		t.Run(name, func(t *testing.T) {
			a := dockerSave(t, map[string]any{}, false, es)
			dir, _, err := unpack(t, a, DefaultLimits)
			if err == nil {
				t.Fatalf("accepted; tree: %v", listAll(dir))
			}
			parent := filepath.Dir(dir)
			if exists(parent, "escape") || exists("/tmp", "pwned") {
				t.Fatal("wrote outside the target")
			}
		})
	}
}

func TestWhiteoutCannotDeleteExtractionParent(t *testing.T) {
	archive := dockerSave(t, map[string]any{}, false, []ent{f(".wh...", "")})
	img, err := Open(archive, DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	parent := t.TempDir()
	dest := filepath.Join(parent, "root")
	marker := filepath.Join(parent, "keep")
	if err := os.Mkdir(dest, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(marker, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := img.Unpack(dest, DefaultLimits); err == nil {
		t.Fatal("invalid whiteout accepted")
	}
	if _, err := os.Stat(marker); err != nil {
		t.Fatalf("outside-root file removed: %v", err)
	}
}

func TestOCIUserIDsCannotTruncate(t *testing.T) {
	root := t.TempDir()
	for _, user := range []string{"4294967296:1000", "1000:4294967296", "4294967295:1000", "-1:1000", "8589934592:1000"} {
		if _, _, _, err := resolveUser(root, user); err == nil {
			t.Errorf("accepted user %s", user)
		}
	}
	uid, gid, _, err := resolveUser(root, "0:0")
	if err != nil || uid != 1000 || gid != 1000 {
		t.Fatalf("root translation changed: %d:%d %v", uid, gid, err)
	}
}

func listAll(dir string) []string {
	var out []string
	filepath.Walk(dir, func(p string, fi os.FileInfo, err error) error { out = append(out, p); return nil })
	return out
}

func TestAbsolutePathsStayInside(t *testing.T) {
	a := dockerSave(t, map[string]any{}, false, []ent{d("/abs/"), f("/abs/file", "x"), sym("link", "/etc/passwd")})
	dir, _, err := unpack(t, a, DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	if !exists(dir, "abs/file") {
		t.Error("absolute path should land inside the root")
	}
	if to, _ := os.Readlink(filepath.Join(dir, "link")); to != "/etc/passwd" {
		t.Errorf("symlink target %q", to)
	}
}

func TestSpecialFilesSkipped(t *testing.T) {
	a := dockerSave(t, map[string]any{}, false, []ent{{name: "dev0", typ: tar.TypeChar, mode: 0o666}, {name: "fifo", typ: tar.TypeFifo, mode: 0o644}, f("ok", "x")})
	dir, st, err := unpack(t, a, DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	if exists(dir, "dev0") || exists(dir, "fifo") || st.SkippedSpecial != 2 {
		t.Errorf("special files: %+v", st)
	}
}

func TestDiffIDMismatch(t *testing.T) {
	a := dockerSave(t, map[string]any{}, true, []ent{f("a", "x")})
	if _, _, err := unpack(t, a, DefaultLimits); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Errorf("err = %v", err)
	}
}

func TestLimits(t *testing.T) {
	a := dockerSave(t, map[string]any{}, false, []ent{f("a", strings.Repeat("x", 1000)), f("b", "y")})
	lim := DefaultLimits
	lim.MaxBytes = 500
	if _, _, err := unpack(t, a, lim); err == nil {
		t.Error("total size limit not enforced")
	}
	lim = DefaultLimits
	lim.MaxFileBytes = 10
	if _, _, err := unpack(t, a, lim); err == nil {
		t.Error("file size limit not enforced")
	}
	lim = DefaultLimits
	lim.MaxEntries = 1
	if _, _, err := unpack(t, a, lim); err == nil {
		t.Error("entry limit not enforced")
	}
	lim = DefaultLimits
	lim.MaxLayers = 0
	if _, _, err := unpack(t, a, lim); err == nil {
		t.Error("layer limit not enforced")
	}
	lim = DefaultLimits
	lim.MaxPathLen = 3
	b := dockerSave(t, map[string]any{}, false, []ent{f("long/path/name", "x")})
	if _, _, err := unpack(t, b, lim); err == nil {
		t.Error("path length limit not enforced")
	}
}

// A few compressed bytes after the end of a layer's files must not cost
// gigabytes of work. The padding of a normal writer stays accepted.
func TestUnpackLimitsWhatFollowsTheFiles(t *testing.T) {
	files := tarOf(t, f("a", "x"))
	for _, tc := range []struct {
		padding int
		ok      bool
	}{{10 << 10, true}, {maxTrailer, true}, {maxTrailer + 1, false}, {64 << 20, false}} {
		layer := append(bytes.Clone(files), make([]byte, tc.padding)...)
		cfg, _ := json.Marshal(map[string]any{"rootfs": map[string]any{"diff_ids": []string{"sha256:" + sha(layer)}}})
		m, _ := json.Marshal([]map[string]any{{"Config": "c.json", "Layers": []string{"l.tar"}}})
		_, _, err := unpack(t, writeArchive(t, map[string][]byte{"manifest.json": m, "c.json": cfg, "l.tar": gz(layer)}), DefaultLimits)
		if (err == nil) != tc.ok {
			t.Errorf("%d bytes after the files: %v", tc.padding, err)
		}
	}
}

func TestUnpackLimitsTheDecodedLayers(t *testing.T) {
	big := map[string]string{"SCHILY.xattr.user.x": strings.Repeat("x", 512<<10)}
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for i := range 8 {
		if err := tw.WriteHeader(&tar.Header{Name: fmt.Sprint("f", i), Typeflag: tar.TypeReg, Mode: 0o644, PAXRecords: big}); err != nil {
			t.Fatal(err)
		}
	}
	tw.Close()
	cfg, _ := json.Marshal(map[string]any{"rootfs": map[string]any{"diff_ids": []string{"sha256:" + sha(buf.Bytes())}}})
	m, _ := json.Marshal([]map[string]any{{"Config": "c.json", "Layers": []string{"l.tar"}}})
	a := writeArchive(t, map[string][]byte{"manifest.json": m, "c.json": cfg, "l.tar": gz(buf.Bytes())})
	if _, _, err := unpack(t, a, DefaultLimits); err != nil {
		t.Fatal(err)
	}
	lim := Limits{MaxLayers: 1, MaxEntries: 100, MaxBytes: 1 << 10, MaxFileBytes: 1 << 10, MaxPathLen: 100}
	if _, _, err := unpack(t, a, lim); err == nil || !strings.Contains(err.Error(), "size limit") {
		t.Fatalf("got %v", err)
	}
}

// The last entry of a name counts, for the index files and for the layers.
func TestTheLastEntryOfANameCounts(t *testing.T) {
	layer := tarOf(t, f("a", "second"))
	cfg, _ := json.Marshal(map[string]any{"rootfs": map[string]any{"diff_ids": []string{"sha256:" + sha(layer)}}})
	m, _ := json.Marshal([]map[string]any{{"Config": "c.json", "Layers": []string{"l.tar"}}})
	archive := filepath.Join(t.TempDir(), "a.tar")
	os.WriteFile(archive, tarOf(t, f("l.tar", string(tarOf(t, f("a", "first")))), f("c.json", "{}"), f("manifest.json", string(m)), f("c.json", string(cfg)), f("l.tar", string(layer))), 0o600)
	dir, _, err := unpack(t, archive, DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "a")); string(b) != "second" {
		t.Errorf("a holds %q", b)
	}
	os.WriteFile(archive, tarOf(t, f(strings.Repeat("n/", 2500)+"x", "x"), f("manifest.json", string(m)), f("c.json", string(cfg)), f("l.tar", string(layer))), 0o600)
	if _, err := Open(archive, DefaultLimits); err == nil {
		t.Error("a name of 5,000 bytes is accepted")
	}
}

func TestAHardLinkToItselfIsRefused(t *testing.T) {
	a := dockerSave(t, map[string]any{}, false, []ent{f("a", "x"), hard("a", "./a")})
	if _, _, err := unpack(t, a, DefaultLimits); err == nil || !strings.Contains(err.Error(), "bad hard link target") {
		t.Fatalf("got %v", err)
	}
}

func TestADirectoryCanReplaceAFileOrALink(t *testing.T) {
	a := dockerSave(t, map[string]any{}, false,
		[]ent{f("file", "x"), sym("link", "other"), d("other"), f("other/keep", "x")},
		[]ent{d("file"), f("file/.wh..wh..opq", ""), f("file/new", "y"), d("link"), f("link/.wh..wh..opq", ""), f("link/new", "y")})
	dir, _, err := unpack(t, a, DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"file/new", "link/new", "other/keep"} {
		if !exists(dir, p) {
			t.Errorf("%s is missing", p)
		}
	}
	if exists(dir, "other/new") {
		t.Error("wrote through the link")
	}
}

func TestOpenRejects(t *testing.T) {
	if _, err := Open(writeArchive(t, map[string][]byte{"hello.txt": []byte("hi")}), DefaultLimits); err == nil {
		t.Error("plain tar accepted")
	}
	two, _ := json.Marshal([]map[string]any{{"Config": "c.json"}, {"Config": "d.json"}})
	if _, err := Open(writeArchive(t, map[string][]byte{"manifest.json": two}), DefaultLimits); err == nil || !strings.Contains(err.Error(), "one image per file") {
		t.Errorf("two images: %v", err)
	}
	m, _ := json.Marshal([]map[string]any{{"Config": "c.json", "Layers": []string{"nope.tar"}}})
	c, _ := json.Marshal(map[string]any{"rootfs": map[string]any{"diff_ids": []string{"sha256:" + strings.Repeat("0", 64)}}})
	if _, err := Open(writeArchive(t, map[string][]byte{"manifest.json": m, "c.json": c}), DefaultLimits); err == nil || !strings.Contains(err.Error(), "missing") {
		t.Errorf("missing layer: %v", err)
	}
	// A config named after its digest must match it.
	bad := strings.Repeat("a", 64) + ".json"
	m, _ = json.Marshal([]map[string]any{{"Config": bad, "Layers": []string{"l.tar"}}})
	if _, err := Open(writeArchive(t, map[string][]byte{"manifest.json": m, bad: c, "l.tar": tarOf(t)}), DefaultLimits); err == nil || !strings.Contains(err.Error(), "does not match its name") {
		t.Errorf("renamed config: %v", err)
	}
}

func TestOCILayout(t *testing.T) {
	layer := gz(tarOf(t, f("hello", "world")))
	diff := sha(tarOf(t, f("hello", "world")))
	cfg, _ := json.Marshal(map[string]any{"architecture": "amd64", "os": "linux",
		"rootfs": map[string]any{"diff_ids": []string{"sha256:" + diff}},
		"config": map[string]any{"Cmd": []string{"/hello"}}})
	man, _ := json.Marshal(map[string]any{
		"config": map[string]any{"digest": "sha256:" + sha(cfg)},
		"layers": []map[string]any{{"digest": "sha256:" + sha(layer)}}})
	idx, _ := json.Marshal(map[string]any{"manifests": []map[string]any{{"digest": "sha256:" + sha(man)}}})
	files := map[string][]byte{
		"index.json":                 idx,
		"blobs/sha256/" + sha(man):   man,
		"blobs/sha256/" + sha(cfg):   cfg,
		"blobs/sha256/" + sha(layer): layer,
	}
	dir, _, err := unpack(t, writeArchive(t, files), DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "hello")); string(b) != "world" {
		t.Errorf("got %q", b)
	}
	// Changing only gzip metadata leaves the decoded tar and diff ID intact,
	// but must fail the compressed descriptor digest as well.
	changed := append([]byte(nil), layer...)
	changed[4] ^= 1 // gzip MTIME, outside the decoded tar
	files["blobs/sha256/"+sha(layer)] = changed
	if _, _, err := unpack(t, writeArchive(t, files), DefaultLimits); err == nil || !strings.Contains(err.Error(), "manifest digest") {
		t.Fatalf("changed compressed blob accepted: %v", err)
	}
	files["blobs/sha256/"+sha(layer)] = layer
	// An index for several platforms in place of the manifest.
	list, _ := json.Marshal(map[string]any{"manifests": []map[string]any{{"digest": "sha256:" + sha(man), "platform": map[string]any{"architecture": "amd64", "os": "linux"}}}})
	nested, _ := json.Marshal(map[string]any{"manifests": []map[string]any{{"digest": "sha256:" + sha(list)}}})
	files["index.json"], files["blobs/sha256/"+sha(list)] = nested, list
	if _, err := Open(writeArchive(t, files), DefaultLimits); err == nil || !strings.Contains(err.Error(), "several platforms. Save it for one platform") {
		t.Errorf("several platforms: %v", err)
	}
	files["index.json"] = idx
	// A manifest that does not match its digest is refused.
	files["blobs/sha256/"+sha(man)] = append([]byte(" "), man...)
	if _, err := Open(writeArchive(t, files), DefaultLimits); err == nil {
		t.Error("tampered manifest accepted")
	}
}

func TestWorkload(t *testing.T) {
	root := t.TempDir()
	os.Chmod(root, 0o755)
	for _, p := range []string{"usr/local/bin", "etc", "app"} {
		os.MkdirAll(filepath.Join(root, p), 0o755)
	}
	os.WriteFile(filepath.Join(root, "usr/local/bin/python3"), []byte("x"), 0o755)
	os.WriteFile(filepath.Join(root, "app/run.sh"), []byte("x"), 0o755)
	os.WriteFile(filepath.Join(root, "etc/passwd"), []byte("root:x:0:0::/root:/bin/sh\nbob:x:1234:2345::/home/bob:/bin/sh\n"), 0o644)
	os.WriteFile(filepath.Join(root, "etc/group"), []byte("bobs:x:77:\n"), 0o644)

	for _, rel := range []string{"usr", "usr/local", "usr/local/bin", "usr/local/bin/python3", "etc", "app", "app/run.sh"} {
		if err := os.Chmod(filepath.Join(root, rel), 0755); err != nil {
			t.Fatal(err)
		}
	}

	mkimg := func(user string, ep, cmd []string, env []string, wd string) *Image {
		img := &Image{}
		img.Config.Config.User, img.Config.Config.Entrypoint, img.Config.Config.Cmd = user, ep, cmd
		img.Config.Config.Env, img.Config.Config.WorkingDir = env, wd
		return img
	}
	w, notes, err := mkimg("bob", []string{"python3"}, []string{"-m", "http.server"}, []string{"A=1"}, "/app").Workload(root)
	if err != nil || w.Argv[0] != "/usr/local/bin/python3" || w.UID != 1234 || w.GID != 2345 || w.Dir != "/app" || len(notes) != 0 {
		t.Errorf("%+v %v %v", w, notes, err)
	}
	w, _, err = mkimg("bob:bobs", nil, []string{"./run.sh"}, nil, "/app").Workload(root)
	if err != nil || w.Argv[0] != "/app/run.sh" || w.GID != 77 {
		t.Errorf("%+v %v", w, err)
	}
	w, notes, err = mkimg("", nil, []string{"/app/run.sh"}, nil, "").Workload(root)
	if err != nil || w.UID != 1000 || len(notes) != 1 || !strings.Contains(notes[0], "root") {
		t.Errorf("root: %+v %v %v", w, notes, err)
	}
	w, _, err = mkimg("4000", nil, []string{"/app/run.sh"}, nil, "").Workload(root)
	if err != nil || w.UID != 4000 || w.GID != 4000 {
		t.Errorf("numeric: %+v %v", w, err)
	}
	for name, img := range map[string]*Image{
		"no command":      mkimg("", nil, nil, nil, ""),
		"missing program": mkimg("bob", nil, []string{"/nope"}, nil, ""),
		"not on path":     mkimg("bob", nil, []string{"nope"}, nil, ""),
		"unknown user":    mkimg("zed", nil, []string{"/app/run.sh"}, nil, ""),
		"unknown group":   mkimg("bob:zz", nil, []string{"/app/run.sh"}, nil, ""),
		"relative dir":    mkimg("bob", nil, []string{"/app/run.sh"}, nil, "app"),
	} {
		if _, _, err := img.Workload(root); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestPrepareTree(t *testing.T) {
	root := t.TempDir()
	os.Chmod(root, 0o755)
	os.MkdirAll(filepath.Join(root, "tmp"), 0o755)
	os.Chmod(filepath.Join(root, "tmp"), 0o777|os.ModeSticky)
	img := &Image{}
	img.Config.Config.Cmd = []string{"/bin/true"}
	os.MkdirAll(filepath.Join(root, "bin"), 0o755)
	os.WriteFile(filepath.Join(root, "bin/true"), nil, 0o755)
	if err := os.Chmod(filepath.Join(root, "bin"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(root, "bin/true"), 0755); err != nil {
		t.Fatal(err)
	}
	w, _, err := img.Workload(root)
	if err != nil {
		t.Fatal(err)
	}
	if err := PrepareTree(root, strings.NewReader("agent"), w); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"proc", "scratch", "vault", "usr/lib/scuro/agent", "etc/scuro/workload.json"} {
		if !exists(root, p) {
			t.Errorf("missing %s", p)
		}
	}
	fi, _ := os.Stat(filepath.Join(root, "tmp"))
	if fi.Mode()&os.ModeSticky == 0 {
		t.Error("existing /tmp was changed")
	}
	// Symlinked mount points are refused.
	r2 := t.TempDir()
	os.Symlink("/tmp", filepath.Join(r2, "proc"))
	if err := PrepareTree(r2, strings.NewReader("a"), w); err == nil {
		t.Error("symlinked /proc accepted")
	}
}

// Opening an archive keeps the index files only, and reads the manifest and
// the config by name, so a pile of small blobs costs no memory.
func TestOpenKeepsOnlyIndexFiles(t *testing.T) {
	files := map[string][]byte{"index.json": []byte("{}"), "manifest.json": []byte("[]"), "a.json": []byte("1")}
	for i := 0; i < 50; i++ {
		files[fmt.Sprintf("blobs/sha256/%064x", i)] = bytes.Repeat([]byte{'x'}, 1<<16)
	}
	f, err := os.Open(writeArchive(t, files))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	small, names, err := scan(f, DefaultLimits, isIndex)
	if err != nil {
		t.Fatal(err)
	}
	if len(small) != 2 || small["index.json"] == nil || small["manifest.json"] == nil || len(names) != 53 {
		t.Fatalf("kept %d files, listed %d", len(small), len(names))
	}
	got, err := readEntry(f, DefaultLimits, "a.json")
	if err != nil || string(got) != "1" {
		t.Fatalf("readEntry: %q %v", got, err)
	}
	if got, err := readEntry(f, DefaultLimits, "missing.json"); err != nil || got != nil {
		t.Fatalf("missing entry: %q %v", got, err)
	}
}
