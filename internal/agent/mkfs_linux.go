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

// makeExt4 formats dev for a persistent disk the workload user owns.
func makeExt4(dev string, uid, gid int) error {
	return formatExt4(dev, uid, gid, false)
}

// makeScratchExt4 formats an ephemeral scratch disk without a journal: the
// disk is wiped on every boot, so journaling only slows boot and doubles
// metadata writes through dm-crypt.
func makeScratchExt4(dev string, uid, gid int) error {
	return formatExt4(dev, uid, gid, true)
}

func formatExt4(dev string, uid, gid int, noJournal bool) error {
	if _, err := os.Stat(mkfsPath); err == nil {
		args := []string{"-q", "-F", "-b", "4096"}
		if noJournal {
			args = append(args, "-O", "^has_journal")
		}
		args = append(args, "-E", "root_owner="+strconv.Itoa(uid)+":"+strconv.Itoa(gid)+",nodiscard", "-m", "0", dev)
		mkfs := exec.Command(mkfsPath, args...)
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
