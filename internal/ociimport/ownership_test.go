package ociimport

import (
	"archive/tar"
	"bytes"
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func ownedLayer(t *testing.T, owner int) string {
	t.Helper()
	layer := tarOf(t, mk(d("app"), 0o700), mk(f("app/prog", "private program"), 0o700), mk(f("app/secret", "private data"), 0o600), hard("app/linked", "app/secret"), d("var/lib/service"), f("var/lib/service/seed", "seed"))
	var out bytes.Buffer
	tw := tar.NewWriter(&out)
	tr := tar.NewReader(bytes.NewReader(layer))
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		h.Uid, h.Gid = owner, 2345
		h.Format = tar.FormatGNU
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if _, err := io.Copy(tw, tr); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	cfg := []byte(`{"architecture":"amd64","os":"linux","config":{"User":"1234:2345","Cmd":["/app/prog"],"WorkingDir":"/app"},"rootfs":{"type":"layers","diff_ids":["sha256:` + sha(out.Bytes()) + `"]}}`)
	return writeArchive(t, map[string][]byte{"layer.tar": out.Bytes(), "cfg.json": cfg, "manifest.json": []byte(`[{"Config":"cfg.json","Layers":["layer.tar"]}]`)})
}

func ownershipTree(t *testing.T) (*Image, string, *Stats) {
	t.Helper()
	archive := ownedLayer(t, 1234)
	img, err := Open(archive, DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	os.Chmod(root, 0o755)
	st, err := img.Unpack(root, DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.MakeReadable(root); err != nil {
		t.Fatal(err)
	}
	return img, root, st
}

func TestOwnershipTranslationAndRootTar(t *testing.T) {
	img, root, st := ownershipTree(t)
	w, _, err := img.WorkloadWithOptions(root, WorkloadOptions{Metadata: st.Metadata, WritablePaths: []string{"/var/lib/service"}})
	if err != nil || w.UID != 1234 || w.GID != 2345 {
		t.Fatalf("%+v %v", w, err)
	}
	// Host ownership was never changed to the guest user.
	fi, err := os.Stat(filepath.Join(root, "app/secret"))
	if err != nil {
		t.Fatal(err)
	}
	if fi.Sys().(*syscall.Stat_t).Uid != uint32(os.Getuid()) {
		t.Fatal("host ownership changed")
	}
	if err := PrepareTree(root, strings.NewReader("agent"), w); err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	if err := WriteRootTar(root, st.Metadata, &b); err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(&b)
	seen := map[string]*tar.Header{}
	data := map[string]string{}
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		copy := *h
		seen[h.Name] = &copy
		d, err := io.ReadAll(tr)
		if err != nil {
			t.Fatal(err)
		}
		data[h.Name] = string(d)
	}
	for _, p := range []string{"app", "app/prog", "app/secret", "app/linked"} {
		h := seen[p]
		if h == nil || h.Uid != 1234 || h.Gid != 2345 {
			t.Fatalf("owner %s: %+v", p, h)
		}
	}
	if seen["app/prog"].Mode != 0o700 || seen["app/secret"].Mode != 0o600 {
		t.Fatal("private modes lost")
	}
	if seen["usr/lib/scuro/agent"].Uid != 0 || seen["etc/scuro/workload.json"].Uid != 0 {
		t.Fatal("agent control files lost root ownership")
	}
	// Walk order may choose either hardlink member as the first inode.
	a, bh := seen["app/secret"], seen["app/linked"]
	if a.Typeflag != tar.TypeLink && bh.Typeflag != tar.TypeLink {
		t.Fatal("hardlink was duplicated")
	}
	if data["app/secret"] != "private data" && data["app/linked"] != "private data" {
		t.Fatal("hardlink contents missing")
	}
	// A different UID and primary GID cannot execute owner-only programs.
	img.Config.Config.User = "999:999"
	if _, _, err := img.WorkloadWithOptions(root, WorkloadOptions{Metadata: st.Metadata}); err == nil {
		t.Fatal("foreign uid executed private program")
	}
}

func TestWritableAliasesAndExecutableRejected(t *testing.T) {
	img, root, st := ownershipTree(t)
	if err := os.Symlink("/run", filepath.Join(root, "var/alias")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, "run"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, paths := range [][]string{{"/app"}, {"/var/alias"}, {"/var/lib/service", "/var/lib/service"}, {"/missing"}} {
		if _, _, err := img.WorkloadWithOptions(root, WorkloadOptions{Metadata: st.Metadata, WritablePaths: paths}); err == nil {
			t.Fatalf("accepted %v", paths)
		}
	}
}

// Optional real-tool verification. CI still exercises the serialized tar above;
// the test branch documents how to enable this EROFS integration check locally.
func TestOwnershipInRealEROFS(t *testing.T) {
	mkfs, dump := os.Getenv("SCURO_TEST_MKFS_EROFS"), os.Getenv("SCURO_TEST_DUMP_EROFS")
	if mkfs == "" || dump == "" {
		t.Skip("set SCURO_TEST_MKFS_EROFS and SCURO_TEST_DUMP_EROFS")
	}
	_, root, st := ownershipTree(t)
	var b bytes.Buffer
	if err := WriteRootTar(root, st.Metadata, &b); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	raw := filepath.Join(t.TempDir(), "root.raw")
	cmd := exec.CommandContext(ctx, mkfs, "-T0", "-U", "00000000-0000-0000-0000-000000000000", "--tar=f", raw)
	cmd.Stdin = &b
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("mkfs: %v %s", err, out)
	}
	out, err := exec.CommandContext(ctx, dump, "--path=/app/secret", raw).CombinedOutput()
	if err != nil {
		t.Fatalf("dump: %v %s", err, out)
	}
	for _, want := range []string{"Uid: 1234", "Gid: 2345", "0600"} {
		if !strings.Contains(string(out), want) {
			t.Fatalf("missing %s in %s", want, out)
		}
	}
	out, err = exec.CommandContext(ctx, dump, "--cat", "--path=/app/secret", raw).CombinedOutput()
	if err != nil || string(out) != "private data" {
		t.Fatalf("data: %q %v", out, err)
	}
}

func TestUnpackRejectsInvalidFileOwners(t *testing.T) {
	for _, uid := range []int{-1, 4294967295, 4294967296} {
		archive := ownedLayer(t, uid)
		img, err := Open(archive, DefaultLimits)
		if err != nil {
			t.Fatal(err)
		}
		_, err = img.Unpack(t.TempDir(), DefaultLimits)
		if err == nil || !strings.Contains(err.Error(), "file owner/group") {
			t.Fatalf("accepted owner %d: %v", uid, err)
		}
	}
}

func TestPrivateStagingCanReadZeroModeGuestDirectories(t *testing.T) {
	archive := dockerSave(t, map[string]any{}, false, []ent{mk(d("."), 0), mk(d("app"), 0), mk(f("app/private", "private"), 0)})
	root, st, err := unpack(t, archive, DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.MakeReadable(root); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(root, "app/private"))
	if err != nil || string(got) != "private" {
		t.Fatalf("private staging unreadable: %q %v", got, err)
	}
	for _, p := range []string{".", "app", "app/private"} {
		if st.Metadata[p].Mode.Perm() != 0 {
			t.Fatalf("guest permission widened: %s", p)
		}
	}
}

func TestGuestPermissionsUsePrimaryGroupAndOwnerPrecedence(t *testing.T) {
	img, root, st := ownershipTree(t)
	for _, p := range []string{"app", "app/prog"} {
		st.Metadata[p] = Entry{UID: 9000, GID: 2345, Mode: 0o750}
	}
	if _, _, err := img.WorkloadWithOptions(root, WorkloadOptions{Metadata: st.Metadata}); err != nil {
		t.Fatalf("primary group execute refused: %v", err)
	}
	img.Config.Config.User = "1234:999"
	if _, _, err := img.WorkloadWithOptions(root, WorkloadOptions{Metadata: st.Metadata}); err == nil {
		t.Fatal("foreign group executed private program")
	}
	img.Config.Config.User = "1234:2345"
	st.Metadata["app"] = Entry{UID: 1234, GID: 2345, Mode: 0o711}
	st.Metadata["app/prog"] = Entry{UID: 1234, GID: 2345, Mode: 0o011}
	if _, _, err := img.WorkloadWithOptions(root, WorkloadOptions{Metadata: st.Metadata}); err == nil {
		t.Fatal("owner used group execute permission despite missing owner execute bit")
	}
}
