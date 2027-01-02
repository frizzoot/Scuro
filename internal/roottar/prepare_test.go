package roottar

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"scuro/internal/packageinventory"
	"scuro/internal/translation"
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
	a, err := Prepare(ctx, dir, export, Controls{Agent: []byte("host agent"), Workload: []byte("host workload")}, limits)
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
		"absolute":             {reg("/app")},
		"escape":               {reg("app/../file")},
		"alias":                {reg("./a"), reg("a")},
		"control character":    {reg("a\nb")},
		"invalid utf8 name":    {reg("bad\xffname")},
		"empty path":           {reg(".")},
		"symlink parent":       {sym("link", "etc"), reg("link/data")},
		"late symlink parent":  {reg("link/data"), sym("link", "etc")},
		"empty symlink":        {sym("etc/link", "")},
		"control char symlink": {sym("etc/link", "bad\ntarget")},
		"invalid utf8 symlink": {sym("etc/link", "bad\xfftarget")},
		"control parent":       {sym("usr", "other")},
		"writable parent":      {{Name: "etc", Typeflag: tar.TypeDir, Mode: 0o777}},
		"mount point":          {reg("vault")},
		"agent":                {reg(agentPath)},
		"workload":             {reg("./" + workloadPath)},
		"inventory":            {reg(packageinventory.Path)},
		"translation":          {reg(translation.Path)},
		"hardlink to agent":    {{Name: "a", Typeflag: tar.TypeLink, Linkname: agentPath}},
		"hardlink to symlink":  {sym("link", "tmp"), {Name: "a", Typeflag: tar.TypeLink, Linkname: "link"}},
		"hardlink cycle":       {{Name: "a", Typeflag: tar.TypeLink, Linkname: "b"}, {Name: "b", Typeflag: tar.TypeLink, Linkname: "a"}},
		"hardlink mode":        {reg("b"), {Name: "a", Typeflag: tar.TypeLink, Linkname: "b", Mode: 0o777}},
		"bad owner":            {{Name: "a", Uid: -1}},
		"setuid":               {{Name: "a", Mode: 0o4755}},
		"setgid":               {{Name: "a", Mode: 0o2755}},
		"device":               {{Name: "dev/x", Typeflag: tar.TypeChar}},
		"fifo":                 {{Name: "fifo", Typeflag: tar.TypeFifo}},
		"missing parent":       {reg("no/such/path")},
	} {
		t.Run(name, func(t *testing.T) {
			if a, err := prepare(t, send(compressed(t, pack(t, headers...))), DefaultLimits()); err == nil || a != nil {
				t.Fatal("accepted invalid tree")
			}
		})
	}
}

func TestTranslator(t *testing.T) {
	elf := make([]byte, 120)
	copy(elf, "\x7fELF\x02\x01\x01")
	elf[16], elf[18], elf[32], elf[54], elf[56], elf[64] = 3, 62, 64, 56, 1, 1
	tree := func(mode int64, uid int, data []byte) []byte {
		var b bytes.Buffer
		w := tar.NewWriter(&b)
		for _, h := range []tar.Header{{Name: "usr/", Typeflag: tar.TypeDir, Mode: 0o755}, {Name: "usr/bin/", Typeflag: tar.TypeDir, Mode: 0o755},
			{Name: "usr/bin/qemu-aarch64", Typeflag: tar.TypeReg, Mode: mode, Uid: uid, Size: int64(len(data))}} {
			if err := w.WriteHeader(&h); err != nil {
				t.Fatal(err)
			}
		}
		w.Write(data)
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		return b.Bytes()
	}
	prepare := func(programs string, raw []byte) (map[string][]byte, error) {
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()
		a, err := Prepare(ctx, t.TempDir(), send(raw), Controls{Agent: []byte("agent"), Workload: []byte("workload"), Programs: programs}, DefaultLimits())
		if err != nil {
			return nil, err
		}
		defer a.Close()
		var out bytes.Buffer
		if _, err := a.WriteTo(&out); err != nil {
			t.Fatal(err)
		}
		files := map[string][]byte{}
		for r := tar.NewReader(&out); ; {
			h, err := r.Next()
			if err == io.EOF {
				return files, nil
			}
			if err != nil {
				t.Fatal(err)
			}
			files[h.Name], _ = io.ReadAll(r)
		}
	}
	files, err := prepare("arm64", tree(0o755, 0, elf))
	if err != nil {
		t.Fatal(err)
	}
	f, err := translation.Parse(files[translation.Path])
	if err != nil || f.SHA256 != fmt.Sprintf("%x", sha256.Sum256(elf)) {
		t.Errorf("%+v, %v", f, err)
	}
	if files, err = prepare("", tree(0o755, 0, elf)); err != nil || files[translation.Path] != nil {
		t.Errorf("an image without translation: %q, %v", files[translation.Path], err)
	}
	for want, raw := range map[string][]byte{
		"no translator":         pack(t),
		"unsafe owner or mode":  tree(0o777, 0, elf),
		"unsafe owner":          tree(0o755, 1000, elf),
		"mode on the":           tree(0o700, 0, elf),
		"not an x86-64 program": tree(0o755, 0, append([]byte("#!/bin/sh\n"), elf...)),
	} {
		if _, err := prepare("arm64", raw); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("want %q, got %v", want, err)
		}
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
	a, err := Prepare(ctx, t.TempDir(), export, Controls{Agent: []byte("agent"), Workload: []byte("workload")}, DefaultLimits())
	if a != nil || !errors.Is(err, context.Canceled) || !stopped {
		t.Fatalf("cancellation: %v, stopped=%v", err, stopped)
	}
}

func TestInventoryAndHardlinks(t *testing.T) {
	const status = "Package: demo\nStatus: install ok installed\nVersion: 1.0\nArchitecture: amd64\n"
	const osRelease = "ID=debian\nVERSION_ID=\"12\"\nVERSION_CODENAME=bookworm\n"
	packWithBodies := func(entries []struct {
		h    tar.Header
		body string
	}) []byte {
		var b bytes.Buffer
		w := tar.NewWriter(&b)
		for _, e := range entries {
			e.h.Size = int64(len(e.body))
			if err := w.WriteHeader(&e.h); err != nil {
				t.Fatal(err)
			}
			if _, err := io.WriteString(w, e.body); err != nil {
				t.Fatal(err)
			}
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		return b.Bytes()
	}
	bad := pack(t, tar.Header{Name: "var", Typeflag: tar.TypeDir}, tar.Header{Name: "var/lib", Typeflag: tar.TypeDir},
		tar.Header{Name: "var/lib/dpkg", Typeflag: tar.TypeDir}, tar.Header{Name: statusPath, Size: int64(len(status))})
	if a, err := prepare(t, send(bad), DefaultLimits()); a != nil || err == nil {
		t.Fatal("accepted invalid inventory")
	}
	raw := packWithBodies([]struct {
		h    tar.Header
		body string
	}{
		{h: tar.Header{Name: "var", Typeflag: tar.TypeDir}},
		{h: tar.Header{Name: "var/lib", Typeflag: tar.TypeDir}},
		{h: tar.Header{Name: "var/lib/dpkg", Typeflag: tar.TypeDir}},
		{h: tar.Header{Name: statusPath, Typeflag: tar.TypeReg}, body: status},
		{h: tar.Header{Name: "var/lib/apt", Typeflag: tar.TypeDir}},
		{h: tar.Header{Name: "var/lib/apt/lists", Typeflag: tar.TypeDir}},
		{h: tar.Header{Name: "var/cache", Typeflag: tar.TypeDir}},
		{h: tar.Header{Name: "var/cache/apt", Typeflag: tar.TypeDir}},
		{h: tar.Header{Name: "usr", Typeflag: tar.TypeDir, Mode: 0o755}},
		{h: tar.Header{Name: "usr/lib", Typeflag: tar.TypeDir, Mode: 0o755}},
		{h: tar.Header{Name: "usr/lib/os-release", Typeflag: tar.TypeReg, Mode: 0o644}, body: osRelease},
		{h: tar.Header{Name: "etc", Typeflag: tar.TypeDir, Mode: 0o755}},
		{h: tar.Header{Name: "etc/os-release", Typeflag: tar.TypeSymlink, Linkname: "../usr/lib/os-release"}},
		{h: tar.Header{Name: "etc/mtab", Typeflag: tar.TypeSymlink, Linkname: "/proc/self/mounts"}},
		{h: tar.Header{Name: "var/run", Typeflag: tar.TypeSymlink, Linkname: "/run"}},
		{h: tar.Header{Name: "chained", Typeflag: tar.TypeLink, Linkname: "other"}},
		{h: tar.Header{Name: "other", Typeflag: tar.TypeLink, Linkname: "z"}},
		{h: tar.Header{Name: "z", Typeflag: tar.TypeReg}, body: "x"},
		{h: tar.Header{Name: "etc/l", Typeflag: tar.TypeSymlink, Linkname: "../tmp"}},
	})
	a, err := prepare(t, send(raw), DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	inv, err := packageinventory.Decode(a.Inventory())
	if err != nil || len(inv.Packages) != 1 || inv.Packages[0].Name != "demo" ||
		inv.Distribution != "debian" || inv.Release != "12" || inv.Codename != "bookworm" {
		t.Fatalf("bad inventory: %+v %v", inv, err)
	}
	var buf bytes.Buffer
	if _, err = a.WriteTo(&buf); err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(&buf)
	foundInv, foundMtab, foundVarRun := false, false, false
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if strings.HasPrefix(h.Name, "var/lib/dpkg") || strings.HasPrefix(h.Name, "var/lib/apt") || strings.HasPrefix(h.Name, "var/cache/apt") {
			t.Fatalf("package metadata was not pruned: %s", h.Name)
		}
		if (h.Name == "other" || h.Name == "z") && (h.Typeflag != tar.TypeLink || h.Linkname != "chained") {
			t.Fatalf("hardlink %s not canonicalized: type=%c link=%q", h.Name, h.Typeflag, h.Linkname)
		}
		if h.Name == "etc/mtab" && h.Typeflag == tar.TypeSymlink && h.Linkname == "/proc/self/mounts" {
			foundMtab = true
		}
		if h.Name == "var/run" && h.Typeflag == tar.TypeSymlink && h.Linkname == "/run" {
			foundVarRun = true
		}
		if h.Name == packageinventory.Path {
			body, err := io.ReadAll(tr)
			foundInv = err == nil && bytes.Equal(body, a.Inventory()) && h.Mode == 0o644 && h.Uid == 0
		}
	}
	if !foundInv || !foundMtab || !foundVarRun {
		t.Fatalf("missing canonical entries: inv=%v mtab=%v varrun=%v", foundInv, foundMtab, foundVarRun)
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
