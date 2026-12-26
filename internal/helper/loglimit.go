package helper

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

// What a VM writes to its console, and what its QEMU writes to its error
// output, lands on the host's disk. Once one of these logs takes maxLogDisk,
// the start of it is given up and the last keepLogDisk stay.
const (
	maxLogDisk    = 16 << 20
	keepLogDisk   = 4 << 20
	logCheckEvery = 2 * time.Second
)

// limitLogs keeps the logs of running VMs small until stop is closed.
func (s *Server) limitLogs(stop <-chan struct{}) {
	t := time.NewTicker(logCheckEvery)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
		}
		s.shorten(s.openLogs()...)
	}
}

func (s *Server) shorten(paths ...string) {
	for _, path := range paths {
		if err := limitLog(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			s.log.Warn("could not shorten a VM's log", "path", path, "err", err)
		}
	}
}

func (s *Server) openLogs() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var paths []string
	for name, r := range s.vms {
		if r.console != "" {
			paths = append(paths, r.console, filepath.Join(s.cfg.LogDir, name+qemuLogExt))
		}
	}
	return paths
}

const (
	fallocKeepSize  = 0x01 // FALLOC_FL_KEEP_SIZE
	fallocPunchHole = 0x02 // FALLOC_FL_PUNCH_HOLE
)

// limitLog frees the disk space of the start of a log that has become too
// large. QEMU keeps writing at its own position in the file, so the file is not
// made shorter: its start becomes a hole.
func limitLog(path string) error {
	f, err := os.OpenFile(path, os.O_WRONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() || !tooLarge(f) {
		return nil
	}
	if end := st.Size() - keepLogDisk; end > 0 {
		if syscall.Fallocate(int(f.Fd()), fallocPunchHole|fallocKeepSize, 0, end) == nil && !tooLarge(f) {
			return nil
		}
	}
	// Space can also be set aside behind the end of the text. The same length
	// again gives it back.
	if st, err := f.Stat(); err == nil && f.Truncate(st.Size()) == nil && !tooLarge(f) {
		return nil
	}
	// This file system has no holes to punch. An empty log is better than a
	// full disk.
	return f.Truncate(0)
}

func tooLarge(f *os.File) bool {
	st, err := f.Stat()
	if err != nil {
		return false
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	return ok && sys.Blocks*512 > maxLogDisk
}
