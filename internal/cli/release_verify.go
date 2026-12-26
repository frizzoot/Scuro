package cli

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"scuro/internal/imagesig"
	"scuro/internal/term"
)

var releaseVerifyUsage = usageOf("release verify")

var releaseSignUsage = usageOf("release sign")

var releaseUsage = usageOf("release")

func releaseCmd(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || (len(args) == 1 && (args[0] == "-h" || args[0] == "--help")) {
		io.WriteString(stdout, fitWidth(releaseUsage))
		return 0
	}
	sign := args[0] == "sign"
	if !sign && args[0] != "verify" {
		term.UIErr(stderr, fmt.Sprintf("Unknown release action %q", args[0]), "List release commands: scuro help release")
		return 2
	}
	fs := flag.NewFlagSet("release "+args[0], flag.ContinueOnError)
	fs.SetOutput(stderr)
	usage := releaseVerifyUsage
	keyHelp := "trusted release publisher public key"
	if sign {
		usage = releaseSignUsage
		keyHelp = "release publisher private key"
	}
	fs.Usage = func() { io.WriteString(stderr, fitWidth(usage)) }
	keyFile := fs.String("key", "", keyHelp)
	sumsFile := fs.String("sums", "", "SHA256SUMS file")
	var sigFile string
	var all bool
	if !sign {
		fs.StringVar(&sigFile, "signature", "", "SHA256SUMS.sig file")
		fs.BoolVar(&all, "all", false, "verify every asset in the checksum file")
	}
	if err := fs.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if *keyFile == "" || *sumsFile == "" || (sign && fs.NArg() != 0) ||
		(!sign && (sigFile == "" || (all && fs.NArg() != 0) || (!all && fs.NArg() != 1))) {
		fs.Usage()
		return 2
	}
	sums, err := readSigningInput(*sumsFile, 1<<20)
	if err == nil {
		if sign {
			err = signRelease(stdout, *keyFile, sums)
		} else {
			paths := fs.Args()
			err = verifyRelease(stdout, *keyFile, *sumsFile, sigFile, sums, paths, all)
		}
	}
	if err != nil {
		term.UIErr(stderr, err.Error())
		return 1
	}
	return 0
}

func signRelease(stdout io.Writer, keyFile string, sums []byte) error {
	if _, err := releaseChecksums(sums); err != nil {
		return err
	}
	key, err := loadSigningKey(keyFile)
	if err != nil {
		return err
	}
	defer key.Destroy()
	_, err = stdout.Write(imagesig.SignRelease(key, sums))
	return err
}

func verifyRelease(stdout io.Writer, keyFile, sumsFile, sigFile string, sums []byte, paths []string, all bool) error {
	pub, err := readSigningInput(keyFile, 8<<10)
	if err != nil {
		return err
	}
	key, err := imagesig.ParsePublic(pub)
	if err != nil {
		return err
	}
	sig, err := readSigningInput(sigFile, imagesig.MaxSignatureFile)
	if err != nil {
		return err
	}
	id, err := imagesig.VerifyRelease(key, sums, sig)
	if err != nil {
		return err
	}
	checks, err := releaseChecksums(sums)
	if err != nil {
		return err
	}
	if all {
		for name := range checks {
			paths = append(paths, filepath.Join(filepath.Dir(sumsFile), name))
		}
		slices.Sort(paths)
	}
	for _, path := range paths {
		expected, ok := checks[filepath.Base(path)]
		if !ok {
			return fmt.Errorf("%s is not listed in the signed checksums", filepath.Base(path))
		}
		actual, err := releaseFileDigest(path)
		if err != nil {
			return err
		}
		if actual != expected {
			return fmt.Errorf("%s does not match its signed SHA-256", filepath.Base(path))
		}
	}
	term.UIOK(stdout, "Verified %d release %s", len(paths), term.Plural(len(paths), "file", "files"))
	term.UIRows(stdout, [2]string{"Publisher", id})
	return nil
}

func releaseChecksums(data []byte) (map[string]string, error) {
	scan := bufio.NewScanner(bytes.NewReader(data))
	checks := map[string]string{}
	for scan.Scan() {
		line := scan.Text()
		hexSum, name, ok := strings.Cut(line, "  ")
		sum, err := hex.DecodeString(hexSum)
		if !ok || err != nil || len(sum) != 32 || !safeReleaseName(name) {
			return nil, errors.New("invalid entry in the release checksums")
		}
		if _, exists := checks[name]; exists {
			return nil, fmt.Errorf("duplicate release checksum for %s", name)
		}
		checks[name] = hex.EncodeToString(sum)
	}
	if err := scan.Err(); err != nil {
		return nil, err
	}
	if len(checks) == 0 {
		return nil, errors.New("the release checksum file is empty")
	}
	return checks, nil
}

func safeReleaseName(name string) bool {
	if name == "" || name[0] == '.' {
		return false
	}
	for _, c := range name {
		if !strings.ContainsRune("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._+~-", c) {
			return false
		}
	}
	return true
}

func readSigningInput(path string, max int64) ([]byte, error) {
	f, err := openSigningInput(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > max {
		return nil, fmt.Errorf("%s exceeds its size limit", filepath.Base(path))
	}
	return data, nil
}

func openSigningInput(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		f.Close()
		return nil, fmt.Errorf("%s must be a regular file", filepath.Base(path))
	}
	return f, nil
}

func releaseFileDigest(path string) (string, error) {
	f, err := openSigningInput(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
