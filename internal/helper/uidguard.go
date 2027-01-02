package helper

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"scuro/internal/gpu"
	"scuro/internal/policy"
)

type uidGuard struct {
	Reason string `json:"reason,omitempty"`
	Name   string
	GPUs   []string
}

func (s *Server) loadUIDGuards() error {
	if err := os.MkdirAll(s.uidGuardDir, 0o700); err != nil {
		return err
	}
	if err := checkOwned(s.uidGuardDir, true, s.cfg.requireRoot()); err != nil {
		return err
	}
	// Make the guard directory itself durable before admitting any VM.
	if err := syncGuardDir(filepath.Dir(s.uidGuardDir)); err != nil {
		return err
	}
	entries, err := os.ReadDir(s.uidGuardDir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".new-") {
			continue // A start must publish the completed guard before granting a UID.
		}
		uid, err := strconv.Atoi(entry.Name())
		if err != nil || uid < s.cfg.UIDBase || uid-s.cfg.UIDBase >= len(s.slots) {
			return fmt.Errorf("helper: unexpected UID guard %s", entry.Name())
		}
		path := filepath.Join(s.uidGuardDir, entry.Name())
		data, err := readOwned(path, 4096, s.cfg.requireRoot())
		if err != nil {
			return fmt.Errorf("read UID guard %s: %w", path, err)
		}
		var guard uidGuard
		if err := json.Unmarshal(data, &guard); err != nil || !policy.ValidName(guard.Name) {
			return fmt.Errorf("helper: invalid UID guard %s", path)
		}
		for _, gpu := range guard.GPUs {
			if !policy.ValidPCIAddr(gpu) {
				return fmt.Errorf("helper: invalid GPU in UID guard %s", path)
			}
			s.gpus[gpu] = guard.Name
			s.holds[gpu] = "interrupted_cleanup"
			switch guard.Reason {
			case "partial_bind", "reset_or_rebind_failed", "cgroup_busy", "uid_cleanup_failed":
				s.holds[gpu] = guard.Reason
			}
		}
		s.slots[uid-s.cfg.UIDBase] = true
		s.log.Error("cleanup of a VM is not complete; its UID and devices stay locked", "name", guard.Name, "uid", uid, "record", path)
	}
	return nil
}

func (s *Server) guardUID(r *running) error {
	if s.uidGuardDir == "" {
		return nil
	}
	path := s.uidGuardPath(r)
	return s.writeGuard(r, path, "")
}

func (s *Server) writeGuard(r *running, path, reason string) error {
	data, err := json.Marshal(uidGuard{Name: r.info.Name, GPUs: r.info.GPUs, Reason: reason})
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(s.uidGuardDir, ".new-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, writeErr := f.Write(data)
	if err := errors.Join(writeErr, f.Sync(), f.Close()); err != nil {
		return err
	}
	if reason != "" {
		if err := os.Rename(f.Name(), path); err != nil {
			return err
		}
	} else if err := os.Link(f.Name(), path); err != nil {
		return err
	}
	return syncGuardDir(s.uidGuardDir)
}

func (s *Server) uidGuardPath(r *running) string {
	return filepath.Join(s.uidGuardDir, strconv.Itoa(r.uid))
}

func (s *Server) finishReservation(r *running, cleanupErr, gpuErr error) {
	if cleanupErr == nil && gpuErr == nil && s.uidGuardDir != "" {
		cleanupErr = ignoreMissing(os.Remove(s.uidGuardPath(r)))
		if cleanupErr == nil {
			cleanupErr = syncGuardDir(s.uidGuardDir)
		}
	}
	if err := errors.Join(cleanupErr, gpuErr); err != nil {
		if len(r.info.GPUs) > 0 {
			reason := "reset_or_rebind_failed"
			var bind *gpu.BindError
			switch {
			case gpuErr == nil:
				reason = "uid_cleanup_failed"
			case errors.As(gpuErr, &bind):
				reason = "partial_bind"
			case strings.HasPrefix(gpuErr.Error(), "GPU release requires an empty cgroup"):
				reason = "cgroup_busy"
			}
			if s.uidGuardDir != "" {
				if err := s.writeGuard(r, s.uidGuardPath(r), reason); err != nil {
					s.log.Error("could not save why a GPU is locked", "err", err)
				}
			}
			s.mu.Lock()
			for _, addr := range r.info.GPUs {
				s.holds[addr] = reason
			}
			s.mu.Unlock()
		}
		s.log.Error("cleanup of a VM is not complete; no other VM can use its UID", "name", s.nameOf(r), "uid", r.uid, "err", err)
	}
	// Keep the live GPU reservation consistent with the durable guard
	// until both the persistent guard and all UID-owned state are reclaimed.
	s.releaseReservation(r, cleanupErr == nil && gpuErr == nil, cleanupErr == nil && gpuErr == nil)
}

func syncGuardDir(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	return errors.Join(f.Sync(), f.Close())
}

func ignoreMissing(err error) error {
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// guardUnrecordedOwnership finds files owned by a VM UID that no guard record
// covers, for example after an interrupted cleanup. Console logs can be
// reclaimed on startup. Persistent guest data and VFIO ownership need
// a check by root before any UID is used again.
func (s *Server) guardUnrecordedOwnership() error {
	dirs := []string{s.cfg.LogDir, s.cfg.VaultDir, s.cfg.DiskDir, s.cfg.DevVFIO}
	if s.cfg.VaultDir != "" {
		entries, err := os.ReadDir(s.cfg.VaultDir)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		for _, e := range entries {
			if e.IsDir() || !policy.ValidName(e.Name()) {
				continue
			}
			dir, err := resolveVault(s.cfg.VaultDir, e.Name(), s.cfg.requireRoot())
			// loadUIDGuards already reserved every interrupted grant.
			// Cleanly stopped vaults have no VM UID. Only isolate a valid
			// location record whose external storage cannot be verified.
			if errors.Is(err, errVaultUnavailable) {
				if s.offlineVaults == nil {
					s.offlineVaults = make(map[string]bool)
				}
				s.offlineVaults[e.Name()] = true
				s.log.Warn("vault offline until mount and helper restart", "name", e.Name(), "err", err)
				continue
			}
			if err != nil {
				return fmt.Errorf("cannot verify VM UID ownership of %s: %w", e.Name(), err)
			}
			dirs = append(dirs, dir)
		}
	}
	for _, dir := range dirs {
		if dir == "" {
			continue
		}
		err := filepath.WalkDir(dir, func(path string, entry os.DirEntry, err error) error {
			if err != nil {
				return ignoreMissing(err)
			}
			if path == dir {
				return nil
			}
			info, err := entry.Info()
			if err != nil {
				return ignoreMissing(err)
			}
			stat, ok := info.Sys().(*syscall.Stat_t)
			if !ok {
				return fmt.Errorf("cannot read the owner of %s", path)
			}
			slot := int(stat.Uid) - s.cfg.UIDBase
			if slot < 0 || slot >= len(s.slots) {
				return nil
			}
			if dir == s.cfg.LogDir && info.Mode().IsRegular() && strings.HasSuffix(path, consoleExt) {
				if err := os.Lchown(path, 0, 0); err == nil {
					return nil
				}
			}
			if dir == s.cfg.DevVFIO {
				group, err := strconv.Atoi(entry.Name())
				if err != nil {
					return fmt.Errorf("a VM user owns the unknown VFIO device %s", path)
				}
				devices, err := s.cfg.Sysfs.GroupMembers(group)
				if err != nil {
					return err
				}
				for _, device := range devices {
					if _, guarded := s.gpus[device]; !guarded {
						s.gpus[device] = "unrecorded-cleanup"
						s.holds[device] = "unrecorded_ownership"
					}
				}
			}
			s.slots[slot] = true
			s.log.Error("VM-owned files without a guard record need cleanup before reuse", "uid", stat.Uid, "path", path)
			return nil
		})
		if err != nil {
			return err
		}
	}
	return nil
}
