package roottar

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"scuro/internal/packageinventory"
)

func pack(t testing.TB, headers ...tar.Header) []byte {
	t.Helper()
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	for _, h := range headers {
		if err := w.WriteHeader(&h); err != nil {
			t.Fatal(err)
		}
		if h.Size > 0 {
			if _, err := w.Write(make([]byte, h.Size)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func compressed(t testing.TB, raw []byte) []byte {
	t.Helper()
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	if _, err := w.Write(raw); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func send(data []byte) Export {
	return func(ctx context.Context, w io.Writer) (error, error) {
		_, err := w.Write(data)
		return err, nil
	}
}

func prepare(t *testing.T, export Export, limits Limits) (*Archive, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	dir := t.TempDir()
	a, err := Prepare(ctx, dir, export, Controls{[]byte("host agent"), []byte("host workload")}, limits)
	if a != nil {
		t.Cleanup(func() { a.Close() })
	}
	if files, e := os.ReadDir(dir); e != nil || len(files) != 0 {
		t.Fatalf("scratch files %v, error %v", files, e)
	}
	return a, err
}

func TestRejectInvalidTree(t *testing.T) {
	reg := func(name string) tar.Header { return tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0o644} }
	sym := func(name, target string) tar.Header {
		return tar.Header{Name: name, Typeflag: tar.TypeSymlink, Linkname: target}
	}
	for name, headers := range map[string][]tar.Header{
		"absolute":                {reg("/app")},
		"escape":                  {reg("app/../file")},
		"alias":                   {reg("./a"), reg("a")},
		"control character":       {reg("a\nb")},
		"empty path":              {reg(".")},
		"symlink parent":          {sym("link", "etc"), reg("link/data")},
		"late symlink parent":     {reg("link/data"), sym("link", "etc")},
		"symlink escape":          {sym("etc/link", "../../file")},
		"link followed by parent": {sym("etc/link", "other/../file")},
		"absolute symlink":        {sym("link", "/etc")},
		"control parent":          {sym("usr", "other")},
		"writable parent":         {{Name: "etc", Typeflag: tar.TypeDir, Mode: 0o777}},
		"mount point":             {reg("vault")},
		"agent":                   {reg(agentPath)},
		"workload":                {reg("./" + workloadPath)},
		"inventory":               {reg(packageinventory.Path)},
		"hardlink to agent":       {{Name: "a", Typeflag: tar.TypeLink, Linkname: agentPath}},
		"hardlink to symlink":     {sym("link", "tmp"), {Name: "a", Typeflag: tar.TypeLink, Linkname: "link"}},
		"hardlink mode":           {reg("b"), {Name: "a", Typeflag: tar.TypeLink, Linkname: "b", Mode: 0o777}},
		"bad owner":               {{Name: "a", Uid: -1}},
		"setuid":                  {{Name: "a", Mode: 0o4755}},
		"setgid":                  {{Name: "a", Mode: 0o2755}},
		"device":                  {{Name: "dev/x", Typeflag: tar.TypeChar}},
		"fifo":                    {{Name: "fifo", Typeflag: tar.TypeFifo}},
		"missing parent":          {reg("no/such/path")},
	} {
		t.Run(name, func(t *testing.T) {
			if a, err := prepare(t, send(compressed(t, pack(t, headers...))), DefaultLimits()); err == nil || a != nil {
				t.Fatal("accepted invalid tree")
			}
		})
	}
}

func TestCompleteStream(t *testing.T) {
	raw := pack(t, tar.Header{Name: "app", Size: 513})
	gz := compressed(t, raw)
	crc := bytes.Clone(gz)
	crc[len(crc)-8] ^= 1
	for name, b := range map[string][]byte{
		"empty": nil, "truncated payload": raw[:516], "no end blocks": raw[:len(raw)-1024],
		"one end block": raw[:len(raw)-512], "short padding": append(bytes.Clone(raw), 0),
		"second tar": bytes.Repeat(raw, 2), "second gzip member": bytes.Repeat(gz, 2),
		"gzip junk": append(bytes.Clone(gz), 0), "missing trailer": gz[:len(gz)-8], "checksum": crc,
	} {
		t.Run(name, func(t *testing.T) {
			if a, err := prepare(t, send(b), DefaultLimits()); err == nil || a != nil {
				t.Fatal("accepted incomplete or ambiguous stream")
			}
		})
	}
	for _, failProducer := range []bool{false, true} {
		fail := errors.New("export failed")
		a, err := prepare(t, func(ctx context.Context, w io.Writer) (error, error) {
			if _, e := w.Write(gz); e != nil {
				return e, nil
			}
			if failProducer {
				return fail, nil
			}
			return nil, fail
		}, DefaultLimits())
		if !errors.Is(err, fail) || a != nil {
			t.Fatalf("lost process failure: %v", err)
		}
	}
}

func TestIndependentLimits(t *testing.T) {
	raw := pack(t, tar.Header{Name: "file", Size: 1 << 20}, tar.Header{Name: "link", Typeflag: tar.TypeSymlink, Linkname: "file"})
	gz := compressed(t, raw)
	lim := DefaultLimits()
	lim.MaxCompressedBytes = int64(len(gz))
	lim.MaxExpandedBytes = int64(len(raw))
	lim.MaxNameLen, lim.MaxLinkLen, lim.MaxEntries, lim.MaxMetadataBytes = 4, 4, 2, 12
	a, err := prepare(t, send(gz), lim)
	if err != nil {
		t.Fatal(err)
	}
	lim.MaxOutputBytes, err = a.WriteTo(io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = prepare(t, send(gz), lim); err != nil {
		t.Fatal(err)
	}
	for field, dec := range map[string]func(*Limits){
		"wire":     func(l *Limits) { l.MaxCompressedBytes-- },
		"decoded":  func(l *Limits) { l.MaxExpandedBytes-- },
		"output":   func(l *Limits) { l.MaxOutputBytes-- },
		"entries":  func(l *Limits) { l.MaxEntries-- },
		"path":     func(l *Limits) { l.MaxNameLen-- },
		"target":   func(l *Limits) { l.MaxLinkLen-- },
		"metadata": func(l *Limits) { l.MaxMetadataBytes-- },
	} {
		t.Run(field, func(t *testing.T) {
			small := lim
			dec(&small)
			if a, err := prepare(t, send(gz), small); err == nil || a != nil {
				t.Fatal("limit ignored")
			}
		})
	}
}

func TestCancellationJoinsProducer(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	stopped := false
	export := func(ctx context.Context, w io.Writer) (error, error) {
		cancel()
		<-ctx.Done()
		stopped = true
		return ctx.Err(), nil
	}
	a, err := Prepare(ctx, t.TempDir(), export, Controls{[]byte("agent"), []byte("workload")}, DefaultLimits())
	if a != nil || !errors.Is(err, context.Canceled) || !stopped {
		t.Fatalf("cancellation: %v, stopped=%v", err, stopped)
	}
}

func TestInventoryAndHardlinks(t *testing.T) {
	const status = "Package: demo\nStatus: install ok installed\nVersion: 1.0\nArchitecture: amd64\n"
	raw := pack(t, tar.Header{Name: "var", Typeflag: tar.TypeDir}, tar.Header{Name: "var/lib", Typeflag: tar.TypeDir},
		tar.Header{Name: "var/lib/dpkg", Typeflag: tar.TypeDir}, tar.Header{Name: statusPath, Size: int64(len(status))},
		tar.Header{Name: "other", Typeflag: tar.TypeLink, Linkname: "z"}, tar.Header{Name: "z", Size: 1},
		tar.Header{Name: "etc/l", Typeflag: tar.TypeSymlink, Linkname: "../tmp"})
	if a, err := prepare(t, send(raw), DefaultLimits()); a != nil || err == nil {
		t.Fatal("accepted invalid inventory")
	}
	copy(raw[4*512:], status)
	a, err := prepare(t, send(raw), DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	inv, err := packageinventory.Decode(a.Inventory())
	if err != nil || len(inv.Packages) != 1 || inv.Packages[0].Name != "demo" {
		t.Fatalf("bad inventory: %v %v", inv, err)
	}
	var buf bytes.Buffer
	if _, err = a.WriteTo(&buf); err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(&buf)
	found := false
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if h.Name == "z" && (h.Typeflag != tar.TypeLink || h.Linkname != "other") {
			t.Fatal("forward hardlink not canonicalized")
		}
		if h.Name == packageinventory.Path {
			body, err := io.ReadAll(tr)
			found = err == nil && bytes.Equal(body, a.Inventory()) && h.Mode == 0o644 && h.Uid == 0
		}
	}
	if !found {
		t.Fatal("missing canonical inventory")
	}
}

func FuzzRootArchive(f *testing.F) {
	raw := pack(f, tar.Header{Name: "entry", Size: 31})
	f.Add(raw)
	f.Add(compressed(f, raw))
	f.Add(make([]byte, 1024))
	f.Add([]byte{0x1f, 0x8b})
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 1<<16 {
			return
		}
		l := DefaultLimits()
		l.MaxExpandedBytes = 1 << 20
		l.MaxEntries = 64
		a, err := prepare(t, send(b), l)
		if err != nil {
			return
		}
		var buf bytes.Buffer
		if _, err = a.WriteTo(&buf); err != nil {
			t.Fatal(err)
		}
		r := tar.NewReader(&buf)
		for {
			h, err := r.Next()
			if err == io.EOF {
				break
			}
			if err != nil {
				t.Fatal(err)
			}
			if strings.HasPrefix(h.Name, "/") || h.Mode&0o6000 != 0 {
				t.Fatalf("unexpected header %q", h.Name)
			}
		}
	})
}
