package imagebuild

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"scuro/internal/strictjson"
)

// DefaultsFile has the pinned defaults of the image builds, relative to the
// folder that Scuro installs. A source checkout has them in mkosi.conf.
const DefaultsFile = "images/defaults.json"

// Defaults are the values that a spec does not have to give.
type Defaults struct {
	Version         int      `json:"version"`
	Release         string   `json:"release"`           // of Debian
	Snapshot        string   `json:"snapshot"`          // date of the package archive
	SourceDateEpoch int64    `json:"source_date_epoch"` // time of the files in an image
	Packages        []string `json:"packages"`          // in every image
}

// ErrPreviewOnly is the answer to a build with the installed recipes.
var ErrPreviewOnly = errors.New("the installed recipes can show the plan of a build with -dry-run. To build the image, go to a Scuro source checkout or pass -root DIR")

// LoadDefaults reads the defaults of a source tree or of the installed files.
func LoadDefaults(root string) (Defaults, error) {
	conf, err := os.ReadFile(filepath.Join(root, MkosiDir, "mkosi.conf"))
	if err == nil {
		return mkosiDefaults(string(conf)), nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return Defaults{}, err
	}
	data, err := os.ReadFile(filepath.Join(root, DefaultsFile))
	if errors.Is(err, fs.ErrNotExist) {
		return Defaults{}, fmt.Errorf("no mkosi config: %s/mkosi.conf is missing", MkosiDir)
	}
	if err != nil {
		return Defaults{}, err
	}
	var d Defaults
	if err := strictjson.Unmarshal(data, &d); err != nil {
		return Defaults{}, fmt.Errorf("%s: %w", DefaultsFile, err)
	}
	return d, d.check()
}

// PackageDefaults is the content of DefaultsFile for the mkosi config at path.
func PackageDefaults(path string) ([]byte, error) {
	conf, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	d := mkosiDefaults(string(conf))
	if err := d.check(); err != nil {
		return nil, err
	}
	data, err := json.MarshalIndent(d, "", "  ")
	return append(data, '\n'), err
}

func (d Defaults) check() error {
	if d.Version != 1 || d.Release == "" || d.Snapshot == "" || d.SourceDateEpoch <= 0 || len(d.Packages) == 0 {
		return errors.New("the defaults of the image builds are not complete")
	}
	return nil
}

func mkosiDefaults(conf string) Defaults {
	d := Defaults{Version: 1, Release: confValue(conf, "Release"), Snapshot: confValue(conf, "Snapshot")}
	d.SourceDateEpoch, _ = strconv.ParseInt(confValue(conf, "SourceDateEpoch"), 10, 64)
	in := false
	for _, l := range strings.Split(conf, "\n") {
		if strings.HasPrefix(l, "Packages=") {
			in = true
			continue
		}
		if in {
			if f := strings.TrimSpace(l); f != "" && (l[0] == ' ' || l[0] == '\t') {
				d.Packages = append(d.Packages, f)
			} else {
				in = false
			}
		}
	}
	return d
}

// HasPackageDefaults reports whether dir has the image files that Scuro installs.
func HasPackageDefaults(dir string) bool {
	st, err := os.Stat(filepath.Join(dir, DefaultsFile))
	return err == nil && st.Mode().IsRegular()
}

// checkSource refuses work that needs more than the installed image files.
func (b *Builder) checkSource() error {
	if _, err := os.Stat(filepath.Join(b.Root, MkosiDir, "mkosi.conf")); err != nil {
		if HasPackageDefaults(b.Root) {
			return ErrPreviewOnly
		}
	}
	return nil
}
