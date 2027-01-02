package helper

import (
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"scuro/internal/helperipc"
	"scuro/internal/imagework"
	"scuro/internal/policy"
	"scuro/internal/strictjson"
)

// groupPopulated accepts only a kernel cgroup beneath the configured mount.
// Missing means no process can still belong to it; unreadable is uncertainty.
func groupPopulated(root, group string) (bool, error) {
	rel, err := filepath.Rel(root, group)
	if err != nil || !filepath.IsAbs(group) || !filepath.IsAbs(root) || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) || filepath.Clean(group) != group {
		return false, errors.New("the recorded cgroup is not one of Scuro")
	}
	st, err := os.Lstat(group)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !st.IsDir() {
		return false, errors.New("the recorded cgroup is not a directory")
	}
	f, err := os.OpenFile(filepath.Join(group, "cgroup.events"), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return false, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 4097))
	if err != nil {
		return false, err
	}
	if len(data) > 4096 {
		return false, errors.New("the cgroup.events file of the VM is too large")
	}
	seen, populated := false, false
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) > 0 && fields[0] == "populated" {
			if seen || len(fields) != 2 || (fields[1] != "0" && fields[1] != "1") {
				return false, errors.New("the cgroup.events file of the VM is not valid")
			}
			seen, populated = true, fields[1] == "1"
		}
	}
	if !seen {
		return false, errors.New("the cgroup.events file of the VM has no populated line")
	}
	return populated, nil
}

func knownBootDigest(s string) bool {
	if len(s) != 71 || !strings.HasPrefix(s, "sha256:") {
		return false
	}
	_, err := hex.DecodeString(s[7:])
	return err == nil && strings.ToLower(s) == s
}

// imageWorkMu serializes reclamation with vault-operation admission. The
// expensive metadata walk never holds the VM-control mutex. A nil-to-known boot
// record can only add a reference while its creator still holds a pin lease.
func (s *Server) vaultImageReferences(skip string) (map[string]string, string) {
	return vaultImageReferences(s.cfg.VaultDir, skip, s.cfg.requireRoot(), s.vaultDir)
}

// vaultImageReferences maps the manifest digest of each image build that an
// encrypted vault under vaults needs to the name of that vault. The second
// value says why this is not known. The vault named skip is left out. dirOf is
// the directory of a vault.
func vaultImageReferences(vaults, skip string, root bool, dirOf func(string) string) (map[string]string, string) {
	refs := map[string]string{}
	if vaults == "" {
		return refs, ""
	}
	if err := checkOwned(vaults, true, root); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, "the directory of the vaults cannot be read or has the wrong owner"
	}
	dir, err := os.Open(vaults)
	if errors.Is(err, os.ErrNotExist) {
		return refs, ""
	}
	if err != nil {
		return nil, "cannot read which images the vaults need"
	}
	defer dir.Close()
	for total := 0; ; {
		entries, err := dir.ReadDir(64)
		if err != nil && err != io.EOF {
			return nil, "cannot read which images the vaults need"
		}
		for _, entry := range entries {
			total++
			if total > 4096 {
				return nil, "too many vaults to check which images they need"
			}
			if strings.HasPrefix(entry.Name(), ".") || entry.Name() == skip {
				continue
			}
			if !policy.ValidName(entry.Name()) {
				return nil, "the directory of the vaults holds an unknown entry"
			}
			if err := checkOwned(dirOf(entry.Name()), true, root); err != nil {
				return nil, "the directory of a vault has the wrong owner or mode"
			}
			if err := checkOwned(filepath.Join(dirOf(entry.Name()), "vault.json"), false, root); err != nil {
				return nil, "the record of a vault has the wrong owner or mode"
			}
			m, err := readVaultMeta(dirOf(entry.Name()))
			if strictjson.IsNewer(err) {
				return nil, "a vault is probably from a newer version of Scuro, so the image it needs is unknown"
			}
			if err != nil {
				return nil, "the record of a vault cannot be read, so the image it needs is unknown"
			}
			if !m.Sealed {
				continue
			}
			if m.Boot == nil || !knownBootDigest(m.Boot.ManifestDigest) || !helperipc.ValidImageName(m.Boot.Image) {
				return nil, "the image that an encrypted vault needs is unknown"
			}
			refs[m.Boot.ManifestDigest] = entry.Name()
			if m.Pending != nil {
				refs[m.Pending.Boot.ManifestDigest] = entry.Name()
			}
		}
		if err == io.EOF {
			return refs, ""
		}
	}
}

// Build references lazily, once per sweep, and check each kernel cgroup fresh.
// Callers hold imageWorkMu; new restores cannot appear between the snapshot and
// deletion. Active creation/VM leases independently protect new vault software.
// The vault named skip does not count.
func (s *Server) pinReferences(skip string) func(imagework.Record) string {
	loaded := false
	var refs map[string]string
	var why string
	return func(record imagework.Record) string {
		populated, err := groupPopulated(s.cfg.CgroupRoot, record.Group)
		if err != nil {
			return "cannot check if processes of the VM are left: " + err.Error()
		}
		if populated {
			return "processes of the VM are still running"
		}
		if !loaded {
			loaded = true
			s.mu.Lock()
			busy := len(s.vaultBusy) > 0
			s.mu.Unlock()
			if busy {
				why = "a vault operation is in progress"
			} else {
				refs, why = s.vaultImageReferences(skip)
			}
		}
		if why != "" {
			return why
		}
		if name := refs[record.Digest]; name != "" {
			return "needed by the encrypted vault " + name
		}
		return ""
	}
}

// releaseImagePin ends the use of a build by a VM that has stopped. The build
// stays while a vault needs it, once: as a kept pin that no longer depends on
// the VM or on this run of the host. dropVault names a vault that is deleted
// next, so it needs no build any more.
func (s *Server) releaseImagePin(pin *imagework.Dir, dropVault string) {
	if pin == nil {
		return
	}
	s.imageWorkMu.Lock()
	defer s.imageWorkMu.Unlock()
	remove := func() {
		if err := pin.Remove(); err != nil {
			s.log.Warn("could not remove the copy of an image build that a VM used", "path", pin.Path, "err", err)
		}
	}
	why := s.pinReferences(dropVault)(pin.Record)
	if why == "" {
		remove()
		return
	}
	defer pin.Close()
	if left, err := groupPopulated(s.cfg.CgroupRoot, pin.Record.Group); err != nil || left {
		s.log.Warn("kept the copy of an image build that a VM used", "path", pin.Path, "reason", why)
		return
	}
	root := s.cfg.requireRoot()
	copies, err := samePins(s.cfg.ImagesDir, pin.Path, pin.Record.Digest, root)
	if err == nil && slices.ContainsFunc(copies, func(p string) bool { return imagework.IsKept(p, root) }) {
		s.pinUse.Lock()
		remove()
		s.pinUse.Unlock()
		return
	}
	if err := pin.Keep(); err != nil {
		s.log.Warn("could not mark the copy of an image build as needed by a vault", "path", pin.Path, "err", err)
		return
	}
	s.log.Info("kept an image build that a vault needs", "path", pin.Path, "reason", why)
}

// recoverImages never touches installed images, signing trust, vault files or
// release floors. The lease and reference checks authorize only private work.
func (s *Server) recoverImages(image string) helperipc.Response {
	if image != "" && !helperipc.ValidImageName(image) {
		return helperipc.Response{Error: "invalid image name"}
	}
	s.imageWorkMu.Lock()
	defer s.imageWorkMu.Unlock()
	var out helperipc.Response
	for _, location := range []struct {
		base, kind string
		keep       func(imagework.Record) string
	}{
		{s.cfg.ImagesDir, imagework.Stage, nil},
		{filepath.Join(s.cfg.ImagesDir, ".pins"), imagework.Pin, s.pinReferences("")},
	} {
		rows, err := imagework.Recover(location.base, location.kind, image, s.cfg.requireRoot(), location.keep)
		for _, row := range rows {
			rel, rerr := filepath.Rel(s.cfg.ImagesDir, row.Path)
			if rerr != nil {
				rel = filepath.Base(row.Path)
			}
			out.ImageRecovery = append(out.ImageRecovery, helperipc.ImageRecovery{Path: rel, State: row.State, Reason: row.Reason})
		}
		if err != nil {
			out.Error = fmt.Sprintf("the cleanup stopped early. The results until then are in the list: %v", err)
			return out
		}
	}
	return out
}
