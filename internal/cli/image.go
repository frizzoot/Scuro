package cli

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"scuro/internal/app"
	"scuro/internal/helperipc"
	"scuro/internal/imagesig"
	"scuro/internal/policy"
	"scuro/internal/secret"
	"scuro/internal/strictjson"
	"scuro/internal/term"
)

var imageKeygenUsage = usageOf("image keygen")

var imageSignDirUsage = usageOf("image sign")

const (
	keyFile = "image-signing.key"
	pubFile = "image-signing.pub"
)

// imageFileCmd runs a step on image files rather than on installed images:
// image keygen, and image sign -dir.
func imageFileCmd(step func([]string, io.Writer, io.Writer) error, args []string, stdout, stderr io.Writer) int {
	err := step(args, stdout, stderr)
	if errors.Is(err, flag.ErrHelp) {
		return 2
	}
	if err != nil {
		term.UIErr(stderr, term.ErrText(err))
		return 1
	}
	return 0
}

func imageKeygen(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("image keygen", flag.ContinueOnError)
	fs.Usage = flagUsage(fs, stderr)
	fs.SetOutput(stderr)
	dir := fs.String("dir", app.DefaultKeyDir(), "directory for the key pair")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 || *dir == "" {
		fmt.Fprint(stderr, imageKeygenUsage)
		return flag.ErrHelp
	}
	if err := os.MkdirAll(*dir, 0o700); err != nil {
		return err
	}
	pubF, privF, err := imagesig.Generate()
	if err != nil {
		return err
	}
	priv := filepath.Join(*dir, keyFile)
	pub := filepath.Join(*dir, pubFile)
	// O_EXCL: never replace an existing key, which would orphan every
	// image signed with it.
	f, err := os.OpenFile(priv, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("%s already exists. Not replacing it", priv)
		}
		return err
	}
	if _, err := f.Write(privF); err != nil {
		f.Close()
		os.Remove(priv)
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.WriteFile(pub, pubF, 0o644); err != nil {
		return err
	}
	k, _ := imagesig.ParsePublic(pubF)
	term.UIOK(stdout, "Made an image signing key")
	term.UIRows(stdout, [2]string{"Key", k.ID})
	fmt.Fprintf(stdout, "  private key %s (keep it secret, and back it up off this machine)\n  public key  %s\n", priv, pub)
	return nil
}

func imageSign(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("image sign", flag.ContinueOnError)
	fs.Usage = flagUsage(fs, stderr)
	fs.SetOutput(stderr)
	keyPath := fs.String("key", filepath.Join(app.DefaultKeyDir(), keyFile), "private key file")
	name := fs.String("name", "", "image name (the signature is bound to it)")
	dirFlag := fs.String("dir", "", "built image directory to sign")
	preserve := fs.Bool("preserve-manifest", false, "refresh the signature over the exact existing manifest")
	release := fs.Uint64("release", 0, "release number (default: one above the newest known)")
	imagesDir := fs.String("images", app.DefaultImagesDir, "installed images, read to pick the next release")
	minDir := fs.String("min-release", defaultMinReleaseDir, "the helper's record of the newest release used, read to pick the next release")
	volume := fs.Bool("volume", false, "sign a data volume directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 || *dirFlag == "" || *name == "" || (*preserve && *release != 0) || (*volume && (*preserve || *release != 0)) {
		fmt.Fprint(stderr, imageSignDirUsage)
		return flag.ErrHelp
	}
	dir := *dirFlag
	if *volume {
		return volumeSign(*keyPath, *name, dir, stdout)
	}
	if !helperipc.ValidImageName(*name) {
		return fmt.Errorf("bad image name %q", *name)
	}

	priv, err := loadSigningKey(*keyPath)
	if err != nil {
		return err
	}
	defer priv.Destroy()

	if *preserve {
		data, m, err := manifestForRefresh(dir)
		if err != nil {
			return err
		}
		if err := publishSignature(filepath.Join(dir, "manifest.sig"), imagesig.Sign(priv, *name, data)); err != nil {
			return err
		}
		term.UIOK(stdout, "Refreshed the signature of %s", *name)
		term.UIRows(stdout, [2]string{"Release", fmt.Sprint(m.Release)}, [2]string{"Key", priv.Public().ID})
		return nil
	}
	out, sig, m, err := signManifest(priv, *name, dir, *release, *imagesDir, *minDir)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), out, 0o644); err != nil {
		return err
	}
	if err := publishSignature(filepath.Join(dir, "manifest.sig"), sig); err != nil {
		return err
	}
	term.UIOK(stdout, "Signed %s", *name)
	term.UIRows(stdout, [2]string{"Release", fmt.Sprint(m.Release)}, [2]string{"Key", priv.Public().ID})
	return nil
}

// volumeSign writes DIR/manifest.sig for a data volume's DIR/manifest.json,
// bound to the volume name.
func volumeSign(keyPath, name, dir string, stdout io.Writer) error {
	if !policy.ValidName(name) {
		return fmt.Errorf("bad volume name %q", name)
	}
	priv, err := loadSigningKey(keyPath)
	if err != nil {
		return err
	}
	defer priv.Destroy()
	data, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil {
		return err
	}
	if err := publishSignature(filepath.Join(dir, "manifest.sig"), imagesig.SignVolume(priv, name, data)); err != nil {
		return err
	}
	term.UIOK(stdout, "Signed the volume %s", name)
	return nil
}

// manifestVersion and maxRelease mirror the helper's ManifestVersion and
// MaxRelease (see the manifest type for why they are repeated).
const (
	manifestVersion = 3
	maxRelease      = 1<<53 - 1
)

const (
	defaultMinReleaseDir = helperipc.DefaultMinReleaseDir
)

// nextRelease returns one above the highest release known for name: the
// manifest being signed, the installed image's manifest, and the helper's
// minimum-release record. Missing files count as 0. Nothing here is trusted
// for security; a number that is too low only makes the helper refuse the
// image, with a message saying so.
func nextRelease(name string, current uint64, imagesDir, minDir string) (uint64, error) {
	high := current
	data, err := os.ReadFile(filepath.Join(imagesDir, name, "manifest.json"))
	switch {
	case err == nil:
		var inst struct {
			Release uint64 `json:"release"`
		}
		if json.Unmarshal(data, &inst) == nil {
			high = max(high, inst.Release)
		}
	case !errors.Is(err, os.ErrNotExist):
		return 0, fmt.Errorf("reading the installed image to pick a release: %w", err)
	}
	data, err = os.ReadFile(filepath.Join(minDir, name))
	switch {
	case err == nil:
		if n, perr := strconv.ParseUint(strings.TrimSpace(string(data)), 10, 64); perr == nil {
			high = max(high, n)
		}
	case !errors.Is(err, os.ErrNotExist):
		return 0, fmt.Errorf("reading the minimum release to pick a release: %w", err)
	}
	if high >= maxRelease {
		return 0, fmt.Errorf("release numbers for %s are exhausted", name)
	}
	return high + 1, nil
}

// loadSigningKey reads the signing key into locked memory, parses it and
// zeroes the file contents. The caller should destroy the result when done.
func loadSigningKey(path string) (*imagesig.PrivateKey, error) {
	buf, err := secret.ReadFile(path, 4096)
	if err != nil {
		return nil, fmt.Errorf("%w (make one with: scuro image keygen)", err)
	}
	defer buf.Destroy()
	priv, err := imagesig.ParsePrivate(buf.Bytes())
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return priv, nil
}

// signManifest reads DIR/manifest.json, upgrades it to the current version
// (adding the kernel's SHA-256 and a release number) and returns the new
// manifest text and its signature. It writes nothing. A release of 0 picks
// one above the newest known for name.
func signManifest(priv *imagesig.PrivateKey, name, dir string, release uint64, imagesDir, minDir string) (out, sig []byte, m app.Manifest, err error) {
	data, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil {
		return nil, nil, m, err
	}
	if err := strictjson.Stored(data, &m); err != nil {
		return nil, nil, m, fmt.Errorf("manifest.json: %w", err)
	}
	if m.Version < 1 || m.Version > manifestVersion {
		return nil, nil, m, fmt.Errorf("manifest.json: %w", cmp.Or(strictjson.Version(m.Version, manifestVersion), fmt.Errorf("version %d unsupported", m.Version)))
	}
	if m.Boot == "disk" {
		return signDiskManifest(priv, name, dir, m, release, imagesDir, minDir)
	}
	if m.Kernel == "" || strings.ContainsAny(m.Kernel, "/\\") || m.Kernel[0] == '.' {
		return nil, nil, m, fmt.Errorf("manifest.json: bad kernel name %q", m.Kernel)
	}
	kernel, err := os.Open(filepath.Join(dir, m.Kernel))
	if err != nil {
		return nil, nil, m, err
	}
	h := sha256.New()
	_, err = io.Copy(h, kernel)
	kernel.Close()
	if err != nil {
		return nil, nil, m, err
	}
	if release == 0 {
		n, err := nextRelease(name, m.Release, imagesDir, minDir)
		if err != nil {
			return nil, nil, m, err
		}
		release = n
	}
	if release > maxRelease {
		return nil, nil, m, fmt.Errorf("release %d is too large", release)
	}
	m.Version = manifestVersion
	m.Release = release
	m.KernelSHA256 = hex.EncodeToString(h.Sum(nil))
	out, err = json.MarshalIndent(m, "", "  ")
	if err != nil {
		return nil, nil, m, err
	}
	out = append(out, '\n')
	return out, imagesig.Sign(priv, name, out), m, nil
}

// signDiskManifest signs an imported disk image again, with a new release. It
// re-reads the disk and refuses if it no longer has the hash the manifest
// names: re-signing vouches for what is installed, never for a changed disk.
func signDiskManifest(priv *imagesig.PrivateKey, name, dir string, m app.Manifest, release uint64, imagesDir, minDir string) (out, sig []byte, _ app.Manifest, err error) {
	if m.Disk == nil || m.Disk.File != "disk.raw" {
		return nil, nil, m, errors.New("manifest.json: bad disk entry")
	}
	sum, err := installedDiskSum(filepath.Join(dir, m.Disk.File), os.Stderr)
	if err != nil {
		return nil, nil, m, err
	}
	if sum != m.Disk.SHA256 {
		return nil, nil, m, errors.New("the installed disk does not match its manifest, so it is not signed again. Import it again with scuro import")
	}
	if release == 0 {
		if release, err = nextRelease(name, m.Release, imagesDir, minDir); err != nil {
			return nil, nil, m, err
		}
	}
	if release > maxRelease {
		return nil, nil, m, fmt.Errorf("release %d is too large", release)
	}
	m.Version, m.Release = manifestVersion, release
	out, err = json.MarshalIndent(m, "", "  ")
	if err != nil {
		return nil, nil, m, err
	}
	out = append(out, '\n')
	return out, imagesig.Sign(priv, name, out), m, nil
}

func checkPublisher(args []string, out, stderr io.Writer) error {
	fs := flag.NewFlagSet("image check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	path := fs.String("export-key", "", "write the verified public key scoped to this image to a new file")
	asJSON := fs.Bool("json", false, "print verification details")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 || !helperipc.ValidImageName(fs.Arg(0)) {
		fmt.Fprint(stderr, usageOf("image check"))
		return flag.ErrHelp
	}
	resp, err := app.DaemonCall(helperipc.Request{Op: helperipc.OpImageVerify, Name: fs.Arg(0)})
	if err != nil {
		return err
	}
	if resp.Error != "" {
		return errors.New(resp.Error)
	}
	img := resp.VerifiedImage
	if img == nil || img.Name != fs.Arg(0) {
		return errors.New("update the daemon and helper to verify publishers")
	}
	key, err := imagesig.ParsePublic([]byte(img.PublicKey))
	if err != nil || key.ID != img.Signer || key.VolumeOnly || len(key.Scope) != 1 || key.Scope[0] != img.Name {
		return errors.New("invalid scoped publisher key")
	}
	if *path != "" {
		// A partial key could lack its scope. Publish the complete file
		// without replacing any existing entry at the requested path.
		f, err := os.CreateTemp(filepath.Dir(*path), ".scuro-publisher-*")
		if err != nil {
			return err
		}
		defer os.Remove(f.Name())
		_, err = io.WriteString(f, img.PublicKey)
		if err = errors.Join(err, f.Sync(), f.Close()); err != nil {
			return err
		}
		if err = os.Link(f.Name(), *path); err != nil {
			return err
		}
	}
	img.PublicKey = ""
	if *asJSON {
		return json.NewEncoder(out).Encode(struct {
			Schema int `json:"schema_version"`
			*helperipc.VerifiedImage
		}{listSchemaVersion, img})
	}
	term.UIOK(out, "Verified %s release %d", img.Name, img.Release)
	term.UIRows(out, [2]string{"Publisher SHA-256", img.Signer})
	return nil
}
