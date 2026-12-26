package helper

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"scuro/internal/daemon"
	"scuro/internal/helperipc"
	"scuro/internal/imagesig"
)

// inProcessHelper runs a real helper. after, when set, may change its answer.
type inProcessHelper struct {
	s     *Server
	after func(*helperipc.Response) (*helperipc.Response, error)
}

func (h *inProcessHelper) Do(r helperipc.Request) (*helperipc.Response, error) {
	resp := h.s.Do(r)
	if h.after != nil {
		return h.after(&resp)
	}
	return &resp, nil
}

// signHost is a daemon with saved state and a real helper that has two unsigned
// images: "native" and the imported disk "disk".
type signHost struct {
	t         *testing.T
	d         *daemon.Daemon
	h         *inProcessHelper
	images    string
	state     string
	good, bad *imagesig.PrivateKey
}

const (
	signNative = `{"version":3,"release":%d,"tier":"native","kernel":"vmlinuz","kernel_sha256":"%x","root":"root.raw","verity":{"data_blocks":10,"root_hash":"abababababababababababababababababababababababababababababababab","salt":"-"}}`
	signDisk   = `{"version":3,"release":%d,"tier":"fullvm","boot":"disk","disk":{"file":"disk.raw","size":%d,"sha256":"%x","firmware":"bios","bus":"virtio","agent":"none"}}`
)

func manifestOf(name string, release int) []byte {
	if name == "disk" {
		content := bytes.Repeat([]byte("d"), 512)
		return fmt.Appendf(nil, signDisk, release, len(content), sha256.Sum256(content))
	}
	return fmt.Appendf(nil, signNative, release, sha256.Sum256([]byte("k")))
}

func newSignHost(t *testing.T) *signHost {
	t.Helper()
	dir := t.TempDir()
	s := &signHost{t: t, images: filepath.Join(dir, "images"), state: filepath.Join(dir, "saved")}
	write := func(path string, data []byte) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	key := func() ([]byte, *imagesig.PrivateKey) {
		pub, priv, err := imagesig.Generate()
		if err != nil {
			t.Fatal(err)
		}
		k, err := imagesig.ParsePrivate(priv)
		if err != nil {
			t.Fatal(err)
		}
		return pub, k
	}
	var pub []byte
	pub, s.good = key()
	_, s.bad = key()
	write(filepath.Join(dir, "keys", "me.pub"), pub)
	for name, files := range map[string]map[string][]byte{
		"native": {"vmlinuz": []byte("k"), "root.raw": []byte("r")},
		"disk":   {"disk.raw": bytes.Repeat([]byte("d"), 512)},
	} {
		files["manifest.json"] = manifestOf(name, 1)
		files["manifest.sig"] = []byte("old signature")
		for f, data := range files {
			write(filepath.Join(s.images, name, f), data)
		}
	}
	if err := os.Mkdir(s.state, 0o700); err != nil {
		t.Fatal(err)
	}
	hs := testServer(t)
	hs.cfg.ImagesDir, hs.cfg.ImageKeysDir = s.images, filepath.Join(dir, "keys")
	s.h = &inProcessHelper{s: hs}
	s.reopen()
	return s
}

// reopen starts the daemon again on the same saved state.
func (s *signHost) reopen() {
	s.t.Helper()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	saved, err := daemon.OpenSaved(s.state, log)
	if err != nil {
		s.t.Fatal(err)
	}
	s.d = &daemon.Daemon{VMs: daemon.NewRegistry(), Helper: s.h, Log: log, Saved: saved}
}

func (s *signHost) sign(uid int, key *imagesig.PrivateKey, name string, release int, preserve bool) helperipc.Response {
	m := manifestOf(name, release)
	return s.d.DoAs(uid, helperipc.Request{Op: helperipc.OpImageSign, Name: name, Manifest: m, Signature: imagesig.Sign(key, name, m), PreserveManifest: preserve})
}

func (s *signHost) file(name, file string) string {
	s.t.Helper()
	b, err := os.ReadFile(filepath.Join(s.images, name, file))
	if err != nil {
		s.t.Fatal(err)
	}
	return string(b)
}

// owner is the recorded owner of the image after a daemon restart, or -1.
func (s *signHost) owner(name string) int {
	s.t.Helper()
	s.reopen()
	b, err := os.ReadFile(filepath.Join(s.state, "image-owners", name))
	if errors.Is(err, os.ErrNotExist) {
		return -1
	}
	if err != nil {
		s.t.Fatal(err)
	}
	uid, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil {
		s.t.Fatal(err)
	}
	return uid
}

func TestRefusedImageSignatureLeavesNoOwner(t *testing.T) {
	s := newSignHost(t)
	for _, name := range []string{"native", "disk"} {
		for what, sign := range map[string]func() helperipc.Response{
			"untrusted key":            func() helperipc.Response { return s.sign(1000, s.bad, name, 2, false) },
			"untrusted key, preserved": func() helperipc.Response { return s.sign(1000, s.bad, name, 1, true) },
			"old release":              func() helperipc.Response { return s.sign(1000, s.good, name, 1, false) },
			"preserved but changed":    func() helperipc.Response { return s.sign(1000, s.good, name, 2, true) },
		} {
			resp := sign()
			if resp.Error == "" {
				t.Fatalf("%s: %s: accepted", name, what)
			}
			if resp.ImageSignUnchanged {
				t.Errorf("%s: %s: the helper's private field reached the client", name, what)
			}
			if s.file(name, "manifest.json") != string(manifestOf(name, 1)) || s.file(name, "manifest.sig") != "old signature" {
				t.Fatalf("%s: %s: a refused signature changed the image", name, what)
			}
			if uid := s.owner(name); uid != -1 {
				t.Errorf("%s: %s: uid %d owns the image after a refused signature", name, what, uid)
			}
		}
		// Another user is not shut out.
		if r := s.sign(1001, s.good, name, 2, false); r.Error != "" {
			t.Fatal(r.Error)
		}
		if uid := s.owner(name); uid != 1001 {
			t.Errorf("%s: owner %d after a good signature", name, uid)
		}
	}
	// An image that does not exist cannot be claimed either.
	m := manifestOf("native", 1)
	if r := s.d.DoAs(1000, helperipc.Request{Op: helperipc.OpImageSign, Name: "future", Manifest: m, Signature: imagesig.Sign(s.good, "future", m)}); r.Error == "" {
		t.Fatal("signed a missing image")
	}
	if uid := s.owner("future"); uid != -1 {
		t.Errorf("uid %d owns an image that does not exist", uid)
	}
}

func TestUncertainImageSignatureKeepsTheOwner(t *testing.T) {
	t.Run("lost reply", func(t *testing.T) {
		s := newSignHost(t)
		s.h.after = func(*helperipc.Response) (*helperipc.Response, error) { return nil, errors.New("connection reset") }
		if s.sign(1000, s.good, "native", 2, false).Error == "" || s.owner("native") != 1000 {
			t.Fatal("a lost reply dropped the owner")
		}
	})
	t.Run("unmarked error", func(t *testing.T) {
		s := newSignHost(t)
		s.h.after = func(*helperipc.Response) (*helperipc.Response, error) {
			return &helperipc.Response{Error: "failed"}, nil
		}
		if s.sign(1000, s.good, "native", 2, false).Error == "" || s.owner("native") != 1000 {
			t.Fatal("an error of unknown extent dropped the owner")
		}
	})
	for _, name := range []string{"native", "disk"} {
		t.Run("partial publication of "+name, func(t *testing.T) {
			s := newSignHost(t)
			// The new manifest goes in; its signature cannot.
			if err := os.MkdirAll(filepath.Join(s.images, name, "manifest.sig.new", "x"), 0o755); err != nil {
				t.Fatal(err)
			}
			if s.sign(1000, s.good, name, 2, false).Error == "" {
				t.Fatal("published")
			}
			if s.file(name, "manifest.json") != string(manifestOf(name, 2)) {
				t.Fatal("the test did not reach a partial publication")
			}
			if uid := s.owner(name); uid != 1000 {
				t.Fatalf("owner %d after a partial publication", uid)
			}
		})
	}
}

func TestRefusedImageSignatureKeepsAnEarlierOwner(t *testing.T) {
	s := newSignHost(t)
	if r := s.sign(1000, s.good, "native", 2, false); r.Error != "" {
		t.Fatal(r.Error)
	}
	for _, uid := range []int{1000, 0} {
		if s.sign(uid, s.bad, "native", 3, false).Error == "" {
			t.Fatal("untrusted signature accepted")
		}
		if got := s.owner("native"); got != 1000 {
			t.Fatalf("owner %d after uid %d was refused", got, uid)
		}
	}
	// Root may sign an image whose record cannot be read. The image may have
	// had an owner, so a refusal must not make it anyone's.
	if err := os.WriteFile(filepath.Join(s.state, "image-owners", "native"), []byte("damaged"), 0o600); err != nil {
		t.Fatal(err)
	}
	s.reopen()
	if s.sign(0, s.bad, "native", 3, false).Error == "" {
		t.Fatal("untrusted signature accepted")
	}
	s.reopen()
	if r := s.d.DoAs(1001, helperipc.Request{Op: helperipc.OpImageRemove, Name: "native"}); r.Error == "" {
		t.Fatal("a refused signature opened an image with a damaged owner record to every user")
	}
}

func TestRefusedImageSignatureReportsAStuckOwnerRecord(t *testing.T) {
	s := newSignHost(t)
	s.h.after = func(r *helperipc.Response) (*helperipc.Response, error) {
		// Make the record impossible to remove, also for root.
		p := filepath.Join(s.state, "image-owners", "native")
		return r, errors.Join(os.Remove(p), os.MkdirAll(filepath.Join(p, "x"), 0o755))
	}
	if r := s.sign(1000, s.bad, "native", 2, false); !strings.Contains(r.Error, "could not be removed") {
		t.Fatalf("a claim that stayed was not reported: %q", r.Error)
	}
}

func TestImageSignWithOwnersOff(t *testing.T) {
	s := newSignHost(t)
	s.d.NoOwners = true
	if s.sign(1000, s.bad, "native", 2, false).Error == "" {
		t.Fatal("untrusted signature accepted")
	}
	if r := s.sign(1000, s.good, "native", 2, false); r.Error != "" {
		t.Fatal(r.Error)
	}
	if uid := s.owner("native"); uid != -1 {
		t.Fatalf("owner %d recorded with owners off", uid)
	}
}

func TestImageSignatureRefreshKeepsTheManifest(t *testing.T) {
	s := newSignHost(t)
	for _, name := range []string{"native", "disk"} {
		if r := s.sign(1000, s.good, name, 2, false); r.Error != "" {
			t.Fatal(r.Error)
		}
		if err := os.WriteFile(filepath.Join(s.images, name, "manifest.sig"), []byte("stale"), 0o644); err != nil {
			t.Fatal(err)
		}
		if r := s.sign(1000, s.good, name, 2, true); r.Error != "" {
			t.Fatalf("%s: refresh refused: %s", name, r.Error)
		}
		if s.file(name, "manifest.json") != string(manifestOf(name, 2)) || s.file(name, "manifest.sig") == "stale" {
			t.Errorf("%s: a refresh must change the signature and only that", name)
		}
		if r := s.sign(1000, s.good, name, 3, true); !strings.Contains(r.Error, "exact installed manifest") {
			t.Errorf("%s: refresh with a changed manifest: %q", name, r.Error)
		}
		// The minimum release did not move: 3 is still the next one.
		if n, err := ReadMinRelease(s.h.s.cfg.MinReleaseDir, name, false); err != nil || n != 2 {
			t.Errorf("%s: minimum release %d, %v", name, n, err)
		}
	}
}
