package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

// qemuInfo is the part of `qemu-img info --output=json` that matters here. The
// report is read as a whole: what it does not describe is not imported.
type qemuInfo struct {
	Format      string      `json:"format"`
	Filename    string      `json:"filename"`
	VirtualSize int64       `json:"virtual-size"`
	Backing     string      `json:"backing-filename"`
	FullBacking string      `json:"full-backing-filename"`
	Children    []qemuChild `json:"children"`
	Specific    struct {
		Type string                     `json:"type"`
		Data map[string]json.RawMessage `json:"data"`
	} `json:"format-specific"`
}

type qemuChild struct {
	Name string    `json:"name"`
	Info *qemuInfo `json:"info"`
}

// qemuFormatKeys are the format-specific fields Scuro accepts, per format.
// Any other field is a feature this import does not know, and is refused. The
// ones that point at other files or need a key are named in qemuRefusals.
var qemuFormatKeys = map[string]map[string]bool{
	"qcow2": {"compat": true, "compression-type": true, "lazy-refcounts": true,
		"refcount-bits": true, "corrupt": true, "extended-l2": true, "bitmaps": true},
	"vmdk": {"cid": true, "parent-cid": true, "create-type": true, "extents": true},
	"file": {},
}

// qemuRefusals say why a known field is refused.
var qemuRefusals = map[string]string{
	"data-file":     "keeps its data in another file",
	"data-file-raw": "keeps its data in another file",
	"encrypt":       "is encrypted",
}

// checkNoExternalRefs refuses a disk that points at other files or that uses a
// feature Scuro does not import. A qcow2 data file, a backing file or a VMDK
// extent elsewhere would be read, converted into the raw copy and signed, so
// the guest could read that file. qemu-img runs in a launcher that, where the
// kernel allows, lets it open only this disk. It returns the virtual size.
func checkNoExternalRefs(qemuImg, format, disk string, sandbox bool) (int64, error) {
	argv := limitArgv([]string{qemuImg, "info", "--output=json", "-U", "-f", format, "--", disk}, 0, sandbox, []string{disk}, nil)
	cmd := exec.Command(argv[0], argv[1:]...)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		msg := fmt.Sprintf("qemu-img could not read %s: %s", disk, firstNonEmpty(strings.TrimSpace(errb.String()), err.Error()))
		if sandbox {
			msg += ". A disk that names other files is not imported"
		}
		return 0, errors.New(msg)
	}
	return parseQemuInfo(out.Bytes(), disk)
}

func parseQemuInfo(data []byte, disk string) (int64, error) {
	var qi qemuInfo
	if err := json.Unmarshal(data, &qi); err != nil {
		return 0, errors.New("could not read the qemu-img report for the disk")
	}
	self := realPath(disk)
	if err := checkQemuNode(&qi, disk, self); err != nil {
		return 0, err
	}
	return qi.VirtualSize, nil
}

// checkQemuNode checks one image of the report and the images below it.
func checkQemuNode(qi *qemuInfo, disk, self string) error {
	if ref := firstNonEmpty(qi.FullBacking, qi.Backing); ref != "" {
		return fmt.Errorf("%s depends on another file (%s). Flatten it first, for example: qemu-img convert -O qcow2 SOURCE flat.qcow2", disk, ref)
	}
	kind := qi.Specific.Type
	if len(qi.Specific.Data) > 0 || kind != "" {
		allowed, known := qemuFormatKeys[kind]
		if !known {
			return fmt.Errorf("%s uses a disk feature that Scuro does not import (%s)", disk, firstNonEmpty(kind, "unknown"))
		}
		for key, value := range qi.Specific.Data {
			if why, ok := qemuRefusals[key]; ok {
				return fmt.Errorf("%s %s (%s). Convert it to a single plain file first", disk, why, key)
			}
			if !allowed[key] {
				return fmt.Errorf("%s uses a disk feature that Scuro does not import (%s)", disk, key)
			}
			if kind == "vmdk" && key == "parent-cid" && string(value) != "4294967295" {
				return fmt.Errorf("%s depends on a parent disk. Flatten it first", disk)
			}
		}
		var extents []struct {
			Filename string `json:"filename"`
		}
		if raw, ok := qi.Specific.Data["extents"]; ok {
			if err := json.Unmarshal(raw, &extents); err != nil {
				return errors.New("could not read the qemu-img report for the disk")
			}
		}
		for _, e := range extents {
			if realPath(e.Filename) != self {
				return fmt.Errorf("%s uses a separate extent file (%s). Convert it to a single file first", disk, e.Filename)
			}
		}
	}
	for _, c := range qi.Children {
		if c.Info == nil {
			return fmt.Errorf("%s has a component the report does not describe (%s)", disk, c.Name)
		}
		if c.Info.Filename != "" && realPath(c.Info.Filename) != self {
			return fmt.Errorf("%s uses another file (%s). Convert it to a single file first", disk, c.Info.Filename)
		}
		if err := checkQemuNode(c.Info, disk, self); err != nil {
			return err
		}
	}
	return nil
}

// realPath is p made absolute with symbolic links resolved where possible.
func realPath(p string) string {
	abs, err := filepath.Abs(p)
	if err != nil {
		return p
	}
	if r, err := filepath.EvalSymlinks(abs); err == nil {
		return r
	}
	return abs
}

// limitArgv starts Scuro's unprivileged, resource-limited tool launcher. With
// sandbox, the tool may read ro and write rw (plus its own program files) and
// nothing else; see import_sandbox_linux.go.
func limitArgv(argv []string, fsize int64, sandbox bool, ro, rw []string) []string {
	out := []string{"/proc/self/exe", "--import-tool", strconv.FormatInt(fsize, 10)}
	if sandbox {
		out = append(out, "-sandbox")
	}
	for _, p := range ro {
		out = append(out, "-ro", p)
	}
	for _, p := range rw {
		out = append(out, "-rw", p)
	}
	return append(append(out, "--"), argv...)
}

// createPrivate makes a new empty file only its owner can use; it fails if the
// path exists.
func createPrivate(path string) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	return f.Close()
}
