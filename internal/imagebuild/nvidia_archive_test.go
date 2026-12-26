package imagebuild

import (
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// testKeyFingerprint is gpg's fingerprint of testdata/pgp-test-key.asc, a
// throwaway key made for this test.
const testKeyFingerprint = "D4CF4C09D43A22F0F1F6F05D5573208DAFFB9100"

func TestCheckedKeyAcceptsOnlyTheOneKey(t *testing.T) {
	armored, err := os.ReadFile("testdata/pgp-test-key.asc")
	if err != nil {
		t.Fatal(err)
	}
	bin, err := pgpDearmor(armored)
	if err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string][]byte{"armored": armored, "binary": bin} {
		got, err := checkedKey(data, testKeyFingerprint)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if back, err := pgpDearmor(got); err != nil || !bytes.Equal(back, bin) {
			t.Errorf("%s: the key changed: %v", name, err)
		}
	}
	// A second key with another fingerprint: the same key made a second later.
	packets, err := pgpPackets(bin)
	if err != nil {
		t.Fatal(err)
	}
	other := bytes.Clone(bin)
	i := bytes.Index(other, packets[0].body)
	other[i+4]++
	if _, err := checkedKey(other, testKeyFingerprint); err == nil {
		t.Fatal("the second key has the fingerprint of the first")
	}
	block := string(armored)
	for name, data := range map[string][]byte{
		"empty":                    nil,
		"text":                     []byte("hello"),
		"cut":                      bin[:len(bin)-3],
		"unterminated":             []byte(pgpBegin + "\n\nAAAA\n"),
		"second key packet":        append(bytes.Clone(bin), other...),
		"second armored block":     append(bytes.Clone(armored), pgpArmor(other)...),
		"other key first":          append(bytes.Clone(other), bin...),
		"bytes after the key":      append(bytes.Clone(bin), 0),
		"secret key packet":        append(bytes.Clone(bin), 0xc5, 1, 4),
		"key in the same block":    pgpArmor(append(bytes.Clone(bin), other...)),
		"wrong checksum":           []byte(strings.Replace(block, "\n=", "\n=AAA", 1)),
		"empty checksum":           regexp.MustCompile(`\n=.*\n`).ReplaceAll(armored, []byte("\n=\n")),
		"data after the checksum":  []byte(strings.Replace(block, pgpEnd, "AAAA\n"+pgpEnd, 1)),
		"key behind an end marker": append(bytes.Clone(armored), other...),
	} {
		got, err := checkedKey(data, testKeyFingerprint)
		if name == "key behind an end marker" {
			// Outside the block, so it is not part of the key that apt gets.
			if back, _ := pgpDearmor(got); err != nil || !bytes.Equal(back, bin) {
				t.Errorf("%s: %v", name, err)
			}
			continue
		}
		if err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestPGPPacketLengths(t *testing.T) {
	for _, n := range []int{0, 1, 191, 192, 300, 8383, 8384, 70000} {
		body := bytes.Repeat([]byte{7}, n)
		heads := map[string][]byte{
			"old": {0x80 | pgpUserID<<2 | 2, byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)},
			"new": {0xc0 | pgpUserID, 255, byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)},
		}
		switch {
		case n < 192:
			heads["short"] = []byte{0xc0 | pgpUserID, byte(n)}
		case n < 8384:
			heads["short"] = []byte{0xc0 | pgpUserID, byte((n-192)>>8 + 192), byte(n - 192)}
		}
		for name, head := range heads {
			got, err := pgpPackets(append(head, body...))
			if err != nil || len(got) != 1 || got[0].tag != pgpUserID || len(got[0].body) != n {
				t.Errorf("%s format, %d bytes: %d packets, %v", name, n, len(got), err)
			}
		}
	}
}

func TestPrepareNVIDIA(t *testing.T) {
	key, err := os.ReadFile("testdata/pgp-test-key.asc")
	if err != nil {
		t.Fatal(err)
	}
	gz := func(s string) []byte {
		var buf bytes.Buffer
		w := gzip.NewWriter(&buf)
		w.Write([]byte(s))
		w.Close()
		return buf.Bytes()
	}
	base := nvidiaArchiveURL["trixie"]
	index := "Package: libcuda1\nVersion: 595.112.07-1\n\nPackage: libcuda1\nVersion: 620.70.06-1\n\n" +
		"Package: nvidia-smi\nVersion: 595.112.07-1\n\nPackage: firmware-nvidia-gsp\nVersion: 595.112.07-1\n"
	files := map[string][]byte{base + "/" + nvidiaKeyFile: key, base + "/Packages.gz": gz(index)}
	b := &Builder{Sleep: func(time.Duration) {}, Fetch: func(url string) ([]byte, error) {
		if d, ok := files[url]; ok {
			return d, nil
		}
		return nil, os.ErrNotExist
	}}
	old := nvidiaKeyFingerprint
	t.Cleanup(func() { nvidiaKeyFingerprint = old })

	// A key that is not NVIDIA's is refused before anything is written.
	dir := filepath.Join(t.TempDir(), "apt")
	if _, err := b.prepareNVIDIA(dir, "trixie", "595.112.07"); err == nil || !strings.Contains(err.Error(), "not the expected") {
		t.Fatalf("wrong key: %v", err)
	}
	if _, err := os.Stat(dir); err == nil {
		t.Error("wrote the sandbox tree for a refused key")
	}

	nvidiaKeyFingerprint = testKeyFingerprint
	got, err := b.prepareNVIDIA(dir, "trixie", "595.112.07")
	if err != nil {
		t.Fatal(err)
	}
	want := "--sandbox-tree=" + dir + " --package=libcuda1=595.112.07-1 --package=nvidia-smi=595.112.07-1 --package=firmware-nvidia-gsp=595.112.07-1"
	if strings.Join(got, " ") != want {
		t.Errorf("got %v\nwant %s", got, want)
	}
	src, _ := os.ReadFile(filepath.Join(dir, "etc/apt/sources.list.d/scuro-nvidia.sources"))
	if !strings.Contains(string(src), "URIs: "+base+"/\nSuites: /\nSigned-By: /etc/apt/keyrings/scuro-nvidia.asc") {
		t.Errorf("sources: %s", src)
	}
	pref, _ := os.ReadFile(filepath.Join(dir, "etc/apt/preferences.d/scuro-nvidia"))
	if !strings.Contains(string(pref), "Package: firmware-nvidia-gsp libcuda1 nvidia-smi\nPin: version 595.112.07-1\nPin-Priority: 990") || !strings.Contains(string(pref), "Pin-Priority: 100") {
		t.Errorf("preferences: %s", pref)
	}
	k, _ := os.ReadFile(filepath.Join(dir, "etc/apt/keyrings/scuro-nvidia.asc"))
	if got, err := checkedKey(k, testKeyFingerprint); err != nil || !bytes.Equal(got, k) {
		t.Errorf("the written key: %v", err)
	}

	// Names and versions from the index cannot add settings to apt's files.
	for _, extra := range []string{"Package: *\nVersion: 595.112.07-1\n", "Package: LibCuda\nVersion: 595.112.07-1\n"} {
		files[base+"/Packages.gz"] = gz(index + "\n" + extra)
		if _, err := b.prepareNVIDIA(dir, "trixie", "595.112.07"); err == nil || !strings.Contains(err.Error(), "not valid") {
			t.Errorf("%q: %v", extra, err)
		}
	}
	files[base+"/Packages.gz"] = gz(strings.ReplaceAll(index, "595.112.07-1", "595.112.07-1*"))
	if _, err := b.prepareNVIDIA(dir, "trixie", "595.112.07"); err == nil || !strings.Contains(err.Error(), "not valid") {
		t.Errorf("version with a pattern: %v", err)
	}
	files[base+"/Packages.gz"] = gz(index)

	// A version the archive lacks, a missing firmware build, and a release
	// NVIDIA has no repository for are refused.
	if _, err := b.prepareNVIDIA(dir, "trixie", "595.99.02"); err == nil || !strings.Contains(err.Error(), "595.99.02") {
		t.Errorf("missing driver: %v", err)
	}
	if _, err := b.prepareNVIDIA(dir, "trixie", "620.70.06"); err == nil || !strings.Contains(err.Error(), "nvidia-smi") {
		t.Errorf("incomplete driver: %v", err)
	}
	if _, err := b.prepareNVIDIA(dir, "forky", "595.112.07"); err == nil {
		t.Error("unknown release accepted")
	}
}

func TestDownloadStopsOnMissingFile(t *testing.T) {
	n := 0
	b := &Builder{Sleep: func(time.Duration) {}, Fetch: func(string) ([]byte, error) { n++; return nil, httpStatus(404) }}
	if _, err := b.download("https://x/key.pub"); err == nil || n != 1 || !strings.Contains(err.Error(), "HTTP 404") {
		t.Errorf("err %v after %d tries", err, n)
	}
}
