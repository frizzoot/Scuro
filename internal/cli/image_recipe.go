package cli

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"scuro/internal/app"
	"scuro/internal/buildinfo"
	"scuro/internal/helperipc"
	"scuro/internal/imagebuild"
	"scuro/internal/imagesig"
	"scuro/internal/recipe"
	"scuro/internal/term"
)

// recipeStore has the recipes of the images that this account built.
func recipeStore() (recipe.Store, error) {
	dir, err := userStateDir()
	return recipe.Store{Dir: filepath.Join(dir, "recipes")}, err
}

// recipeOptions are the options of scuro build that change what is in the
// image. With one of them, the recipe of Scuro is the person's own.
var recipeOptions = []string{"name", "kernel", "release", "snapshot", "package", "repo", "workload", "login"}

// buildOrigin says what a build is made from. specPath is the build file, or
// "", and set has the options that were given.
func buildOrigin(root, specPath string, set map[string]bool) (o recipe.Origin, err error) {
	if specPath != "" {
		data, err := app.ReadSmallFile(specPath, imagebuild.MaxSpecSize)
		if err != nil {
			return o, err
		}
		o.SHA256 = fmt.Sprintf("sha256:%x", sha256.Sum256(data))
		name := filepath.Base(filepath.Dir(specPath))
		if specPath == filepath.Join(root, "images", name, "spec.json") {
			o.Recipe = name
		}
	}
	for _, name := range recipeOptions {
		if set[name] {
			o.Options = append(o.Options, name)
		}
	}
	return o, nil
}

// snapshotFrom says who chose the archive date. given is the spec before the
// defaults were added.
func snapshotFrom(given *imagebuild.Spec, set map[string]bool) string {
	switch {
	case set["snapshot"]:
		return recipe.FromOption
	case given.Snapshot != "":
		return recipe.FromSpec
	}
	return recipe.FromScuro
}

// recipeKeeper saves the recipe of a portable build when its image is installed.
type recipeKeeper struct {
	store     recipe.Store
	record    recipe.Record
	keyPath   string
	err       io.Writer
	installed func(image string) (manifest string, err error)
}

func newRecipeKeeper(r *imagebuild.Resolved, origin recipe.Origin, from, compression, keyPath string, stderr io.Writer) (*recipeKeeper, error) {
	store, err := recipeStore()
	if err != nil {
		return nil, err
	}
	in := recipe.Inputs{Spec: r.Spec, SnapshotFrom: from, Sources: []string{r.BuilderSource}, Compression: compression}
	if r.BuilderSecuritySource != "" {
		in.Sources = append(in.Sources, r.BuilderSecuritySource)
	}
	if t, err := time.Parse("20060102T150405Z", r.Spec.Snapshot); err == nil {
		in.SourceDateEpoch = t.Unix()
	}
	if in.WorkloadSHA256, err = workloadDigest(r); err != nil {
		return nil, err
	}
	k := &recipeKeeper{store: store, keyPath: keyPath, err: stderr, installed: installedManifest,
		record: recipe.Record{Image: r.Spec.Name, Origin: origin, Inputs: in, Result: recipe.Result{Scuro: buildinfo.Current().Version}}}
	if info := r.KernelInfo(); info != nil {
		k.record.Result.KernelVersion = info.Version
	}
	return k, nil
}

func workloadDigest(r *imagebuild.Resolved) (string, error) {
	data, err := imagebuild.WorkloadFile(r.BuilderWorkload)
	return fmt.Sprintf("sha256:%x", sha256.Sum256(data)), err
}

// published is the step of the builder around the publication of an image. The
// image counts more than its recipe, so a problem is only a warning.
func (k *recipeKeeper) published(dir, compression string) func(error) {
	staged, err := k.stage(dir, compression)
	return func(failed error) {
		if staged != nil {
			now, ierr := k.installed(k.record.Image)
			if failed != nil && ierr == nil && now == "" {
				now = "none" // no image at all, so this one is not there
			}
			err = errors.Join(ierr, staged.Finish(now))
		}
		if err != nil && failed == nil {
			term.UIWarn(k.err, "The image is installed, but its recipe may not be saved: %s", term.ErrText(err))
		}
	}
}

func (k *recipeKeeper) stage(dir, compression string) (*recipe.Staged, error) {
	data, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil {
		return nil, err
	}
	var m app.Manifest
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, err
	}
	key, err := loadSigningKey(k.keyPath)
	if err != nil {
		return nil, err
	}
	defer key.Destroy()
	// The key file can change after the image was signed.
	sig, err := app.ReadSmallFile(filepath.Join(dir, "manifest.sig"), imagesig.MaxSignatureFile)
	if err != nil {
		return nil, err
	}
	if _, err := imagesig.Verify([]imagesig.PublicKey{key.Public()}, k.record.Image, data, sig); err != nil {
		return nil, errors.New("the signing key changed during the build")
	}
	r := k.record
	r.Release, r.Manifest = m.Release, fmt.Sprintf("sha256:%x", sha256.Sum256(data))
	r.Result.Architecture, r.Result.KernelSHA256, r.Result.AgentSHA256 = m.Architecture, m.KernelSHA256, m.AgentSHA256
	r.Result.InventorySHA256, r.Result.Compression = m.InventorySHA256, compression
	return k.store.Stage(r, key)
}

// installedManifest returns the manifest digest of the installed image, or ""
// when there is no such image.
func installedManifest(image string) (string, error) {
	im, err := installedImage(image)
	if im == nil {
		return "", err
	}
	return im.Manifest, err
}

func installedImage(name string) (*helperipc.ImageInfo, error) {
	resp, err := app.DaemonCall(helperipc.Request{Op: helperipc.OpImages})
	if err != nil {
		return nil, &app.DaemonDown{Err: err}
	}
	if resp.Error != "" {
		return nil, errors.New(resp.Error)
	}
	for _, im := range resp.Images {
		if im.Name == name {
			return &im, nil
		}
	}
	return nil, nil
}

func imageRecipe(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] != "show" && args[0] != "forget" {
		fmt.Fprint(stderr, usageOf("image recipe"))
		return 2
	}
	command := "image recipe " + args[0]
	fs := flag.NewFlagSet(command, flag.ContinueOnError)
	fs.Usage = flagUsage(fs, stderr)
	fs.SetOutput(stderr)
	asJSON := false
	if args[0] == "show" {
		fs.BoolVar(&asJSON, "json", false, "print JSON")
	}
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	if fs.NArg() != 1 || !helperipc.ValidImageName(fs.Arg(0)) {
		fmt.Fprint(stderr, usageOf(command))
		return 2
	}
	store, err := recipeStore()
	if err != nil {
		term.UIErr(stderr, term.ErrText(err))
		return 1
	}
	name := fs.Arg(0)
	if args[0] == "forget" {
		n, err := store.Forget(name)
		switch {
		case err != nil:
			term.UIErr(stderr, term.ErrText(err))
			return 1
		case n == 0:
			term.UIOK(stdout, "No recipe is saved for the image %s", name)
		default:
			term.UIOK(stdout, "Deleted the recipe of the image %s", name)
		}
		return 0
	}
	im, err := installedImage(name)
	if err != nil {
		if down := new(app.DaemonDown); errors.As(err, &down) {
			app.DaemonUnreachable(stderr, down.Err)
		} else {
			term.UIErr(stderr, term.ErrText(err))
		}
		return 1
	}
	keys, err := imagesig.LoadDir(helperipc.DefaultImageKeysDir, nil)
	if err != nil {
		term.UIErr(stderr, "Cannot read the trusted image keys: "+term.ErrText(err))
		return 1
	}
	return showRecipe(store, name, im, keys, asJSON, stdout, stderr)
}

// The states of a saved recipe.
const (
	recipeCurrent   = "current"   // for the installed build
	recipeOther     = "other"     // for an earlier build, or the image is gone
	recipeUntrusted = "untrusted" // changed, or from a key that the host does not trust
)

func recipeState(f *recipe.Found) string {
	switch {
	case !f.Verified:
		return recipeUntrusted
	case !f.Installed:
		return recipeOther
	}
	return recipeCurrent
}

func showRecipe(store recipe.Store, name string, im *helperipc.ImageInfo, keys []imagesig.PublicKey, asJSON bool, stdout, stderr io.Writer) int {
	manifest := ""
	if im != nil {
		manifest = im.Manifest
	}
	f, err := store.Find(name, manifest, keys)
	if err != nil {
		term.UIErr(stderr, term.ErrText(err))
		return 1
	}
	if f == nil {
		term.UIErr(stderr, "No recipe is saved for the image "+name)
		return 1
	}
	state := recipeState(f)
	if asJSON {
		return writeJSONObject(stdout, stderr, map[string]any{"name": name, "state": state, "recipe": f.Record})
	}
	in, debian := f.Inputs, f.Inputs.Spec.Release
	if programs := in.Spec.Programs(); programs != "" {
		debian += " for " + programs
	}
	from := map[string]string{recipe.FromScuro: "default of Scuro", recipe.FromSpec: "from the build file", recipe.FromOption: "chosen with -snapshot"}[in.SnapshotFrom]
	term.UIRows(stdout,
		[2]string{"Image", fmt.Sprintf("%s release %d", name, f.Release)},
		[2]string{"Recipe", originText(f.Origin)},
		[2]string{"Debian", debian + ", archive date " + snapshotDate(in.Spec.Snapshot) + " (" + from + ")"},
		[2]string{"Packages", strings.Join(in.Spec.Packages, " ")},
		[2]string{"Workload", filepath.Base(filepath.Dir(in.Spec.Workload))},
		[2]string{"Kernel", f.Result.KernelVersion},
		[2]string{"Compression", f.Result.Compression},
		[2]string{"Built With", f.Result.Scuro})
	switch state {
	case recipeUntrusted:
		term.UIWarn(stdout, "The signature of this recipe does not match the image, or the host does not trust its key")
	case recipeOther:
		term.UIWarn(stdout, "This recipe is not for the installed image. Another build replaced that image, or it was removed")
	}
	return 0
}

func originText(o recipe.Origin) string {
	text := o.Recipe + " of Scuro"
	if o.Recipe == "" {
		text = "Your own build file"
		if o.SHA256 == "" {
			text = "Options of scuro build"
		}
	}
	if len(o.Options) > 0 {
		text += ", changed with -" + strings.Join(o.Options, " -")
	}
	return text
}

// snapshotDate is the day of an archive date such as 20261227T000000Z.
func snapshotDate(s string) string {
	t, err := time.Parse("20060102T150405Z", s)
	if err != nil {
		return s
	}
	return t.Format("2006-01-02")
}
