package helper

import (
	"os"
	"path/filepath"
	"testing"

	"scuro/internal/imagesig"
	"scuro/internal/vaultbackup"
	"scuro/internal/vaultformat"
)

// The image and the vault of a host with 64-bit ARM.
func TestWriteAlpha4(t *testing.T) {
	onARM(t)
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	out := filepath.Join(os.Getenv("SCURO_ALPHA1"), "arm64")
	s := testServer(t)
	s.cfg.ImagesDir, s.cfg.VaultDir = filepath.Join(out, "helper", "images"), filepath.Join(out, "helper", "vaults")
	pub := filepath.Join(out, "etc", "image-keys", "publisher.pub")
	check(os.MkdirAll(filepath.Dir(pub), 0o755))
	check(os.WriteFile(pub, imagesig.MarshalPublic(testKey.pub), 0o644))
	writeImage(t, s.cfg.ImagesDir, `{"version":3,"release":1,"architecture":"arm64","tier":"native","kernel":"vmlinuz","kernel_sha256":"`+kernelHash+`","root":"root.raw",
 "verity":{"data_blocks":10,"root_hash":"`+kernelHash+`","salt":"-"}}`)
	img, err := LoadImage(s.cfg.ImagesDir, "base", false, []imagesig.PublicKey{testKey.pub})
	check(err)

	p := vaultPolicy(t, "")
	p.Name = "sealed"
	var cleanups []func() error
	v, err := s.prepareVault(p, os.Getuid(), 1000, &cleanups)
	check(err)
	check(recordInitialVaultBoot(v, vaultbackup.NewBoot("base", img.ManifestDigest, "quiet")))
	h := vaultformat.Header{Kind: vaultformat.KindSealed, Blob: []byte("made-up blob one")}
	b, err := h.Encode()
	check(err)
	f, err := os.OpenFile(v.raw, os.O_WRONLY, 0)
	check(err)
	_, err = f.Write(b)
	check(err)
	check(f.Close())
	check(os.Truncate(v.raw, vaultformat.HeaderSize))
}
