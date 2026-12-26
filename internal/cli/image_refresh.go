package cli

import (
	"encoding/json"
	"errors"
	"flag"
	"io"
	"os"
	"path/filepath"

	"scuro/internal/app"
	"scuro/internal/imagesig"
	"scuro/internal/kernelstore"
	"scuro/internal/term"
)

func kernelRefreshSignature(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("kernel refresh-signature", flag.ContinueOnError)
	fs.SetOutput(stderr)
	keyPath := fs.String("key", "", "private kernel publisher key file")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if *keyPath == "" || fs.NArg() != 2 || !kernelstore.Kind(fs.Arg(0)) {
		term.UIErr(stderr, "Usage: scuro kernel refresh-signature -key FILE cpu|gpu REVIEWED_DIR")
		return 2
	}
	if err := refreshKernelSignature(*keyPath, fs.Arg(0), fs.Arg(1)); err != nil {
		term.UIErr(stderr, err.Error())
		return 1
	}
	term.UIOK(stdout, "Refreshed the kernel signature of %s", fs.Arg(0))
	return 0
}

func refreshKernelSignature(keyPath, kind, dir string) error {
	key, err := loadSigningKey(keyPath)
	if err != nil {
		return err
	}
	defer key.Destroy()
	data, err := readSigningInput(filepath.Join(dir, "manifest.json"), 16<<10)
	if err != nil {
		return err
	}
	sig := imagesig.SignKernel(key, kind, data)
	if _, err := kernelstore.VerifySignature(dir, kind, key.Public(), sig); err != nil {
		return err
	}
	return publishSignature(filepath.Join(dir, "manifest.sig"), sig)
}

func manifestForRefresh(dir string) ([]byte, app.Manifest, error) {
	var m app.Manifest
	b, err := readSigningInput(filepath.Join(dir, "manifest.json"), 64<<10)
	if err != nil {
		return nil, m, err
	}
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, m, err
	}
	if m.Version != manifestVersion || m.Release == 0 {
		return nil, m, errors.New("signature refresh needs a current manifest with a release number")
	}
	return b, m, nil
}

func publishSignature(path string, data []byte) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".manifest-signature-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	err = f.Chmod(0644)
	if err == nil {
		_, err = f.Write(data)
	}
	if err == nil {
		err = f.Sync()
	}
	if err := errors.Join(err, f.Close()); err != nil {
		return err
	}
	if err := os.Rename(f.Name(), path); err != nil {
		return err
	}
	parent, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer parent.Close()
	return parent.Sync()
}
