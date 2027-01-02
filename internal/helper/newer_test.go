package helper

import (
	"path/filepath"
	"strings"
	"testing"

	"scuro/internal/olddata"
	"scuro/internal/strictjson"
)

// A vault and a disk that a newer version of Scuro wrote stay as they are. They
// keep their place in the list, and do not start.
func TestStorageOfNewerVersion(t *testing.T) {
	for name, change := range map[string][]string{"field": {`"future_field":true`}, "version": {`"version":2`, "version"},
		"format": {`"version":2,"owner":["a"]`, "version", "owner"}} {
		t.Run(name, func(t *testing.T) {
			s, keys := oldServer(t, olddata.Alpha4)
			vault := olddata.Later(t, filepath.Join(s.vaultDir("sealed"), "vault.json"), change[0], change[1:]...)
			if _, err := readVaultMeta(s.vaultDir("sealed")); !strictjson.IsNewer(err) {
				t.Errorf("the vault: %v", err)
			}
			var cleanups []func() error
			if _, err := s.prepareVault(oldPolicy(t, "sealed", ""), 1000, 1000, &cleanups); !strictjson.IsNewer(err) {
				t.Errorf("the start with the vault: %v", err)
			}
			if _, why := s.vaultImageReferences(""); !strings.Contains(why, "newer version of Scuro") {
				t.Errorf("the image builds to keep: %q", why)
			}
			list, err := s.vaults(0)
			if err != nil || len(list) != 3 {
				t.Errorf("the list has %d vaults (%v)", len(list), err)
			}
			for _, v := range list {
				if v.Name == "sealed" && !strings.Contains(v.Error, "newer version of Scuro") {
					t.Errorf("the list says %q", v.Error)
				}
			}
			vault()

			if name == "field" {
				return // a disk record may have more fields
			}
			disk := olddata.Later(t, filepath.Join(s.diskDir("files"), "disk.json"), change[0], change[1:]...)
			if _, err := readDiskMeta(s.diskDir("files")); !strictjson.IsNewer(err) {
				t.Errorf("the disk: %v", err)
			}
			s.cfg.OVMFCode, s.cfg.OVMFVars = "/made-up/OVMF_CODE.fd", "/made-up/OVMF_VARS.fd"
			img, err := LoadImage(s.cfg.ImagesDir, "imported", false, keys)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := s.prepareDisk(diskTestPolicy(t, "files", ""), "imported", img, 1000, 1000, &cleanups); !strictjson.IsNewer(err) {
				t.Errorf("the start with the disk: %v", err)
			}
			disk()
		})
	}
}
