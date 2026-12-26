package agent

import (
	"fmt"
	"os"
	"os/exec"
	"strconv"

	"scuro/internal/mkext4"
)

// mkfsPath is the image's own formatter. When it is there the agent uses it;
// minimal images (container images, for example) do not have one, and then
// the agent writes the file system itself (internal/mkext4).
const mkfsPath = "/usr/sbin/mkfs.ext4"

// makeExt4 formats dev for a disk the workload user owns.
func makeExt4(dev string, uid, gid int) error {
	if _, err := os.Stat(mkfsPath); err == nil {
		mkfs := exec.Command(mkfsPath, "-q", "-F", "-b", "4096", "-E", "root_owner="+strconv.Itoa(uid)+":"+strconv.Itoa(gid)+",nodiscard", "-m", "0", dev)
		mkfs.Stdout, mkfs.Stderr = os.Stderr, os.Stderr
		return runChild(mkfs)
	}
	Logf("no %s in the image; formatting with the built-in formatter", mkfsPath)
	f, err := os.OpenFile(dev, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	if err := mkext4.Make(f, mkext4.Options{UID: uid, GID: gid}); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return fmt.Errorf("sync: %w", err)
	}
	return f.Close()
}
