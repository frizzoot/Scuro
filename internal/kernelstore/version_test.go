package kernelstore

import (
	"bytes"
	"compress/gzip"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// armImage is a made-up Image.gz: a boot header, then text at offset, then
// zeros up to size.
func armImage(t testing.TB, magic, text string, offset, size int) []byte {
	t.Helper()
	image := make([]byte, size)
	copy(image[min(56, size):], magic)
	copy(image[offset:], text)
	var out bytes.Buffer
	z := gzip.NewWriter(&out)
	if _, err := z.Write(image); err != nil {
		t.Fatal(err)
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

const armMagic = "ARM\x64"
const armBanner = "Linux version 6.18.71-scuro-cpu (scuro@scuro) (gcc 13.3.0) #1 SMP\n\x00"

func TestARMVersion(t *testing.T) {
	// The text can lie anywhere, also across two of the windows that are read.
	for _, offset := range []int{64, 5000, 1<<16 - 142, 1<<16 - 100, 1<<16 - 3, 1 << 16, 1<<17 - 80, 1<<18 - 70} {
		version, arch, err := identify(bytes.NewReader(armImage(t, armMagic, armBanner, offset, 1<<18)), offset%2 == 0)
		if err != nil || version != "6.18.71-scuro-cpu" || arch != arm64 {
			t.Errorf("text at %d: %q, %q, %v", offset, version, arch, err)
		}
	}
	// Other text of the kernel can start in the same way.
	if v, err := Version(bytes.NewReader(armImage(t, armMagic, "Linux version of something else\x00"+armBanner, 9000, 1<<16))); err != nil || v != "6.18.71-scuro-cpu" {
		t.Errorf("second text: %q, %v", v, err)
	}
}

// Packing reads a kernel to its end. A kernel that is only looked at can be cut
// off behind its version.
func TestARMKernelIsComplete(t *testing.T) {
	good := armImage(t, armMagic, armBanner, 5000, 1<<18)
	bad := "Linux version 6.\x1b[31m "
	other := strings.Replace(armBanner, "6.18.71", "6.18.72", 1)
	for name, c := range map[string]struct {
		data        []byte
		look, whole string // the error, or "" for the version
	}{
		"complete":                   {good, "", ""},
		"the same version twice":     {armImage(t, armMagic, armBanner+armBanner, 1<<16-100, 1<<18), "", ""},
		"a bad text first":           {armImage(t, armMagic, bad+armBanner, 64, 1<<16), "", ""},
		"a bad text at a window end": {armImage(t, armMagic, bad+armBanner, 1<<16-20, 1<<18), "", ""},
		"two versions":               {armImage(t, armMagic, armBanner+other, 64, 1<<16), "", "two versions"},
		"without its checksum":       {good[:len(good)-8], "", "cannot unpack"},
		"with a wrong checksum":      {append(bytes.Clone(good[:len(good)-8]), make([]byte, 8)...), "", "cannot unpack"},
		"with other data behind it":  {append(bytes.Clone(good), "text"...), "", "cannot unpack"},
	} {
		for whole, want := range map[bool]string{false: c.look, true: c.whole} {
			v, _, err := identify(bytes.NewReader(c.data), whole)
			if want == "" && (err != nil || v != "6.18.71-scuro-cpu") || want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
				t.Errorf("%s, whole %v: %q, %v, want %q", name, whole, v, err, want)
			}
		}
	}
}

func TestARMVersionRefuses(t *testing.T) {
	good := armImage(t, armMagic, armBanner, 1<<20, 1<<21)
	damaged := bytes.Clone(armImage(t, armMagic, strings.Repeat("some text ", 1000), 64, 1<<20))
	damaged[len(damaged)/2] ^= 0xff
	for name, c := range map[string]struct {
		data []byte
		want string
	}{
		"another architecture": {armImage(t, "RSCV", armBanner, 64, 4096), "for 64-bit ARM"},
		"short":                {armImage(t, "", "", 0, 10), "for 64-bit ARM"},
		"no version":           {armImage(t, armMagic, "", 64, 4096), "has no version"},
		"long version":         {armImage(t, armMagic, "Linux version 6"+strings.Repeat("9", 200), 64, 4096), "no valid version"},
		"strange version":      {armImage(t, armMagic, "Linux version 6.\x1b[31m ", 64, 4096), "invalid kernel version"},
		"cut off":              {good[:len(good)/3], "cannot unpack"},
		"damaged":              {damaged, "kernel boot image"},
		"only the first bytes": {[]byte{0x1f, 0x8b}, "not a Linux kernel"},
		"empty":                {nil, "not a Linux kernel"},
	} {
		if v, err := Version(bytes.NewReader(c.data)); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %q, %v, want %q", name, v, err, c.want)
		}
	}
}

// A small file can unpack to a huge one. Reading stops at the limit.
func TestARMVersionStopsAtTheLimit(t *testing.T) {
	var out bytes.Buffer
	z := gzip.NewWriter(&out)
	header := make([]byte, 64)
	copy(header[56:], armMagic)
	z.Write(header)
	zeros := make([]byte, 1<<20)
	for range maxImage >> 20 {
		z.Write(zeros)
	}
	io.WriteString(z, armBanner)
	z.Close()
	if v, err := Version(bytes.NewReader(out.Bytes())); err == nil || !strings.Contains(err.Error(), "has no version") {
		t.Errorf("%d bytes: %q, %v", out.Len(), v, err)
	}
	if v, _, err := identify(bytes.NewReader(out.Bytes()), true); err == nil || !strings.Contains(err.Error(), "too large") {
		t.Errorf("%d bytes: %q, %v", out.Len(), v, err)
	}
}

func FuzzVersion(f *testing.F) {
	f.Add(armImage(f, armMagic, armBanner, 64, 4096))
	f.Add([]byte{0x1f, 0x8b})
	f.Fuzz(func(t *testing.T, data []byte) {
		if v, err := Version(bytes.NewReader(data)); err == nil && (v == "" || len(v) > 80 || strings.ContainsAny(v, " \n\x1b")) {
			t.Errorf("version %q", v)
		}
	})
}

func armFixture(t *testing.T, number string) (kernel, config string) {
	t.Helper()
	_, config, _ = buildFixture(t, "cpu", "6.18.71-scuro-cpu", "")
	kernel = filepath.Join(t.TempDir(), "Image.gz")
	if err := os.WriteFile(kernel, armImage(t, armMagic, armBanner, 4096, 1<<16), 0o644); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(config)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(config, append([]byte("#\n# Linux/arm64 "+number+" Kernel Configuration\n#\n"), data...), 0o644); err != nil {
		t.Fatal(err)
	}
	return kernel, config
}

// An x86-64 computer can pack an ARM kernel. Only an ARM host installs it.
func TestARMBundle(t *testing.T) {
	s, key := testStore(t)
	kernel, config := armFixture(t, "6.18.71")
	var arm bytes.Buffer
	if err := Pack(&arm, "cpu", kernel, config, "", 1, key); err != nil {
		t.Fatal(err)
	}
	info, err := s.ReadBundle("cpu", bytes.NewReader(arm.Bytes()))
	if err != nil || info.Architecture != arm64 || info.Version != "6.18.71-scuro-cpu" {
		t.Fatalf("%+v, %v", info, err)
	}
	const refusal = "this release is for arm64, and this host needs amd64"
	if _, err := s.Preview("cpu", bytes.NewReader(arm.Bytes())); err == nil || !strings.Contains(err.Error(), refusal) {
		t.Errorf("preview on x86-64: %v", err)
	}
	if _, err := s.Install("cpu", bytes.NewReader(arm.Bytes())); err == nil || !strings.Contains(err.Error(), refusal) {
		t.Errorf("install on x86-64: %v", err)
	}
	s.arch = arm64
	if _, err := s.Install("cpu", bytes.NewReader(arm.Bytes())); err != nil {
		t.Fatal(err)
	}
	if k, err := s.Current("cpu"); err != nil || k.Architecture != arm64 {
		t.Errorf("installed: %+v, %v", k, err)
	}
	if _, err := s.Install("cpu", bytes.NewReader(bundle(t, key, "cpu", 9, ""))); err == nil || !strings.Contains(err.Error(), "for amd64, and this host needs arm64") {
		t.Errorf("x86-64 kernel on ARM: %v", err)
	}
}

func TestARMBundleRefuses(t *testing.T) {
	_, key := testStore(t)
	kernel, config := armFixture(t, "6.18.70")
	if err := Pack(io.Discard, "cpu", kernel, config, "", 1, key); err == nil || !strings.Contains(err.Error(), "not that of Linux 6.18.71 for ARM") {
		t.Errorf("configuration of another version: %v", err)
	}
	_, gpuConfig, cert := buildFixture(t, "gpu", "6.18.71-scuro-gpu", "")
	if err := Pack(io.Discard, "gpu", kernel, gpuConfig, cert, 1, key); err == nil {
		t.Error("packed a GPU kernel for ARM")
	}
}

func TestBootImage(t *testing.T) {
	build := t.TempDir()
	if got, want := BootImage(build), filepath.Join(build, "arch/x86/boot/bzImage"); got != want {
		t.Errorf("got %s, want %s", got, want)
	}
	arm := filepath.Join(build, "arch/arm64/boot/Image.gz")
	os.MkdirAll(filepath.Dir(arm), 0o755)
	os.WriteFile(arm, nil, 0o644)
	if got := BootImage(build); got != arm {
		t.Errorf("got %s, want %s", got, arm)
	}
}

func TestStoreUsesTheArchitectureOfTheHost(t *testing.T) {
	s, key := testStore(t)
	s.arch = ""
	_, err := s.Preview("cpu", bytes.NewReader(bundle(t, key, "cpu", 1, "")))
	if (err == nil) != (runtime.GOARCH == amd64) {
		t.Errorf("an x86-64 kernel on %s: %v", runtime.GOARCH, err)
	}
}
