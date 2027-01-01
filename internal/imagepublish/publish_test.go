package imagepublish

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"scuro/internal/strictjson"
)

func nativeBundle(t *testing.T, release uint64, mutate func(*tar.Header)) []byte {
	t.Helper()
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	files := map[string]string{"manifest.json": fmt.Sprintf(`{"release":%d}`, release), "manifest.sig": fmt.Sprintf("sig-%d", release), "vmlinuz": fmt.Sprintf("kernel-%d", release), "root.raw": fmt.Sprintf("root-%d", release)}
	for _, name := range []string{"manifest.json", "manifest.sig", "vmlinuz", "root.raw"} {
		data := files[name]
		h := &tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(data))}
		if mutate != nil {
			mutate(h)
		}
		if h.Typeflag != tar.TypeReg {
			h.Size = 0
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if h.Typeflag == tar.TypeReg {
			if _, err := tw.Write([]byte(data)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func testPublisher(t *testing.T) (Publisher, *uint64) {
	t.Helper()
	dir := t.TempDir()
	floor := new(uint64)
	p := Publisher{ImagesDir: dir, Name: "demo", Minimum: func() (uint64, error) { return *floor, nil }, RaiseMinimum: func(r uint64) error { *floor = r; return nil }, Validate: func(parent, name string) (uint64, error) {
		data, err := os.ReadFile(filepath.Join(parent, name, "manifest.json"))
		if err != nil {
			return 0, err
		}
		var m struct{ Release uint64 }
		if err := json.Unmarshal(data, &m); err != nil {
			return 0, err
		}
		for file, prefix := range map[string]string{"manifest.sig": "sig", "vmlinuz": "kernel", "root.raw": "root"} {
			got, err := os.ReadFile(filepath.Join(parent, name, file))
			if err != nil || string(got) != fmt.Sprintf("%s-%d", prefix, m.Release) {
				return 0, fmt.Errorf("mixed generation: %s %q %v", file, got, err)
			}
		}
		return m.Release, nil
	}}
	return p, floor
}

func publish(t *testing.T, p Publisher, r uint64) {
	t.Helper()
	committed, err := p.Publish(bytes.NewReader(nativeBundle(t, r, nil)))
	if err != nil || !committed {
		t.Fatalf("publish %d: %v committed=%v", r, err, committed)
	}
}

func TestAtomicReplacementKeepsOpenInodes(t *testing.T) {
	p, floor := testPublisher(t)
	publish(t, p, 1)
	old, err := os.Open(filepath.Join(p.ImagesDir, p.Name, "root.raw"))
	if err != nil {
		t.Fatal(err)
	}
	defer old.Close()
	publish(t, p, 2)
	got, err := io.ReadAll(old)
	if err != nil || string(got) != "root-1" {
		t.Fatalf("running inode changed: %q %v", got, err)
	}
	if release, err := p.Validate(p.ImagesDir, p.Name); err != nil || release != 2 || *floor != 2 {
		t.Fatalf("active release=%d floor=%d err=%v", release, *floor, err)
	}
	entries, _ := filepath.Glob(filepath.Join(p.ImagesDir, ".install-*"))
	if len(entries) != 0 {
		t.Fatalf("staging leak: %v", entries)
	}
}

func TestCreateOnlyRefusesExistingImageAndPreservesFloor(t *testing.T) {
	p, floor := testPublisher(t)
	publish(t, p, 1)
	p.CreateOnly = true
	committed, err := p.Publish(bytes.NewReader(nativeBundle(t, 2, nil)))
	if err == nil || committed {
		t.Fatalf("replacement accepted: committed=%v err=%v", committed, err)
	}
	if r, err := p.Validate(p.ImagesDir, p.Name); err != nil || r != 1 || *floor != 1 {
		t.Fatalf("existing image/floor changed: release=%d floor=%d err=%v", r, *floor, err)
	}
}

// The advice to remove a damaged image is wrong for one of a newer Scuro.
func TestInstalledImageThatCannotBeRead(t *testing.T) {
	for _, c := range []struct {
		err    error
		remove bool
	}{{errors.New("bad manifest"), true}, {fmt.Errorf("image demo: %w", &strictjson.NewerError{What: "format version 9"}), false}} {
		p, _ := testPublisher(t)
		publish(t, p, 1)
		validate := p.Validate
		p.Validate = func(parent, name string) (uint64, error) {
			if parent == p.ImagesDir {
				return 0, c.err
			}
			return validate(parent, name)
		}
		_, err := p.Publish(bytes.NewReader(nativeBundle(t, 2, nil)))
		if err == nil || strings.Contains(err.Error(), "scuro image rm") != c.remove || strings.Contains(err.Error(), "Update Scuro") == c.remove {
			t.Errorf("%v: %v", c.err, err)
		}
	}
}

func TestDeferredMinimumLeavesTheRollbackRecord(t *testing.T) {
	p, floor := testPublisher(t)
	publish(t, p, 1)
	p.DeferMinimum = true
	publish(t, p, 2)
	if *floor != 1 {
		t.Fatalf("floor=%d", *floor)
	}
	if got, err := p.Validate(p.ImagesDir, p.Name); err != nil || got != 2 {
		t.Fatalf("installed release %d %v", got, err)
	}
	// The record still refuses an older release.
	*floor = 3
	if _, err := p.Publish(bytes.NewReader(nativeBundle(t, 2, nil))); err == nil {
		t.Fatal("a release below the floor was published")
	}
}

func TestCreateOnlyRespectsRetainedReleaseFloor(t *testing.T) {
	p, floor := testPublisher(t)
	p.CreateOnly = true
	*floor = 5 // image removed earlier; its rollback record remains
	committed, err := p.Publish(bytes.NewReader(nativeBundle(t, 5, nil)))
	if committed || err == nil || *floor != 5 {
		t.Fatalf("recorded floor bypassed: committed=%v floor=%d err=%v", committed, *floor, err)
	}
	if _, err := os.Lstat(filepath.Join(p.ImagesDir, p.Name)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("refused image became installed: %v", err)
	}
	publish(t, p, 6)
	if *floor != 6 {
		t.Fatalf("floor=%d", *floor)
	}
}

func TestConcurrentCreateOnlyPublishers(t *testing.T) {
	p, _ := testPublisher(t)
	// flock coordinates the real on-disk rollback record. Use atomics for
	// the in-memory stand-in: the race detector cannot observe flock ordering.
	var floor atomic.Uint64
	p.Minimum = func() (uint64, error) { return floor.Load(), nil }
	p.RaiseMinimum = func(r uint64) error { floor.Store(r); return nil }
	p.CreateOnly = true
	// Both stage and validate before either obtains the commit lock.
	validate := p.Validate
	ready := make(chan struct{}, 2)
	release := make(chan struct{})
	p.Validate = func(parent, name string) (uint64, error) {
		r, err := validate(parent, name)
		ready <- struct{}{}
		<-release
		return r, err
	}
	type result struct {
		committed bool
		err       error
	}
	results := make(chan result, 2)
	bundle := nativeBundle(t, 1, nil)
	for range 2 {
		go func() { c, err := p.Publish(bytes.NewReader(bundle)); results <- result{c, err} }()
	}
	// A publisher can fail before validation (for example, an unsafe
	// staging directory). In that case there will never be two ready
	// notifications. Release the other worker and report the actual error.
	timer := time.NewTimer(15 * time.Second)
	defer timer.Stop()
	for range 2 {
		select {
		case <-ready:
		case r := <-results:
			close(release)
			select {
			case <-results:
			case <-timer.C:
				t.Errorf("second publisher did not finish")
			}
			t.Fatalf("publisher exited before validation barrier: %v", r.err)
		case <-timer.C:
			close(release)
			t.Fatal("publishers did not reach validation barrier within 15s")
		}
	}
	close(release)
	winners := 0
	for range 2 {
		var r result
		select {
		case r = <-results:
		case <-timer.C:
			t.Fatal("publishers did not finish within 15s")
		}
		if r.committed && r.err == nil {
			winners++
		} else if r.committed || r.err == nil {
			t.Fatalf("inconsistent result: %+v", r)
		}
	}
	if winners != 1 || floor.Load() != 1 {
		t.Fatalf("winners=%d floor=%d", winners, floor.Load())
	}
	if r, err := validate(p.ImagesDir, p.Name); err != nil || r != 1 {
		t.Fatalf("installed image invalid: release=%d err=%v", r, err)
	}
}

func TestPublisherFailureKeepsPreviousBundle(t *testing.T) {
	for _, kind := range []string{"truncated", "traversal", "symlink", "missing", "invalid signature", "stale"} {
		t.Run(kind, func(t *testing.T) {
			p, floor := testPublisher(t)
			publish(t, p, 1)
			var mutate func(*tar.Header)
			switch kind {
			case "traversal":
				mutate = func(h *tar.Header) { h.Name = "../escape" }
			case "symlink":
				mutate = func(h *tar.Header) { h.Typeflag = tar.TypeSymlink; h.Linkname = "/etc/shadow" }
			case "missing":
				mutate = func(h *tar.Header) { h.Name = "unexpected" }
			}
			bundle := nativeBundle(t, 2, mutate)
			if kind == "truncated" {
				bundle = bundle[:len(bundle)/3]
			}
			if kind == "invalid signature" {
				good := p.Validate
				p.Validate = func(parent, name string) (uint64, error) {
					if parent != p.ImagesDir {
						return 0, errors.New("bad signature")
					}
					return good(parent, name)
				}
			}
			if kind == "stale" {
				bundle = nativeBundle(t, 1, nil)
			}
			committed, err := p.Publish(bytes.NewReader(bundle))
			if err == nil || committed {
				t.Fatalf("accepted %s: %v committed=%v", kind, err, committed)
			}
			if r, err := p.Validate(p.ImagesDir, p.Name); err != nil || r != 1 || *floor != 1 {
				t.Fatalf("old bundle damaged: release=%d floor=%d %v", r, *floor, err)
			}
		})
	}
}

func TestPublisherRejectsSymlinkDestination(t *testing.T) {
	p, _ := testPublisher(t)
	outside := t.TempDir()
	os.WriteFile(filepath.Join(outside, "keep"), []byte("keep"), 0o600)
	if err := os.Symlink(outside, filepath.Join(p.ImagesDir, p.Name)); err != nil {
		t.Fatal(err)
	}
	// Production Validate refuses directory symlinks too; even a lax verifier
	// must not cause exchange to publish a link as the installed directory.
	p.Validate = func(parent, name string) (uint64, error) {
		if parent == p.ImagesDir {
			return 0, nil
		}
		return 1, nil
	}
	committed, err := p.Publish(bytes.NewReader(nativeBundle(t, 1, nil)))
	if err == nil || committed {
		t.Fatal("replaced a symlink destination")
	}
	if b, _ := os.ReadFile(filepath.Join(outside, "keep")); string(b) != "keep" {
		t.Fatal("touched outside tree")
	}
}

func TestPublisherReportsCommitBeforeFloorFailure(t *testing.T) {
	p, floor := testPublisher(t)
	publish(t, p, 1)
	p.RaiseMinimum = func(uint64) error { return errors.New("disk full") }
	committed, err := p.Publish(bytes.NewReader(nativeBundle(t, 2, nil)))
	if err == nil || !committed {
		t.Fatalf("committed=%v err=%v", committed, err)
	}
	if r, e := p.Validate(p.ImagesDir, p.Name); e != nil || r != 2 || *floor != 1 {
		t.Fatalf("active generation=%d floor=%d %v", r, *floor, e)
	}
}

// A key can be removed while a large image is still being copied.
func TestKeyRemovedDuringTheCopyStopsThePublication(t *testing.T) {
	p, floor := testPublisher(t)
	publish(t, p, 1)
	check, calls := p.Validate, 0
	p.Validate = func(parent, name string) (uint64, error) {
		if calls++; calls > 1 {
			return 0, errors.New("the signing key is not trusted")
		}
		return check(parent, name)
	}
	committed, err := p.Publish(bytes.NewReader(nativeBundle(t, 2, nil)))
	if err == nil || committed {
		t.Fatalf("committed=%v err=%v", committed, err)
	}
	if r, err := check(p.ImagesDir, p.Name); err != nil || r != 1 || *floor != 1 {
		t.Fatalf("release=%d floor=%d err=%v", r, *floor, err)
	}
}

func TestReadLockKeepsAPublicationOut(t *testing.T) {
	p, _ := testPublisher(t)
	if f, err := ReadLock(p.ImagesDir, p.Name); f != nil || err != nil {
		t.Fatalf("an image that was never published: %v %v", f, err)
	}
	if _, err := ReadLock(p.ImagesDir, "../demo"); err == nil {
		t.Fatal("a path was accepted as an image name")
	}
	publish(t, p, 1)
	lock, err := ReadLock(p.ImagesDir, p.Name)
	if err != nil || lock == nil {
		t.Fatal(lock, err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := p.Publish(bytes.NewReader(nativeBundle(t, 2, nil)))
		done <- err
	}()
	select {
	case err := <-done:
		t.Fatalf("published while the build was being read: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	lock.Close()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestSharedLockExcludesPublication(t *testing.T) {
	p, _ := testPublisher(t)
	publish(t, p, 1)
	shared, err := Lock(p.ImagesDir, p.Name, false, false)
	if err != nil {
		t.Fatal(err)
	}
	defer shared.Close()
	other, err := os.OpenFile(filepath.Join(p.ImagesDir, ".locks", p.Name), os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if err := syscall.Flock(int(other.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); !errors.Is(err, syscall.EWOULDBLOCK) {
		t.Fatalf("exclusive lock was not blocked: %v", err)
	}
}

func TestConcurrentReadersSeeWholeGenerations(t *testing.T) {
	p, _ := testPublisher(t)
	publish(t, p, 1)
	var wg sync.WaitGroup
	failures := make(chan error, 4)
	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				l, err := Lock(p.ImagesDir, p.Name, false, false)
				if err != nil {
					failures <- err
					return
				}
				_, err = p.Validate(p.ImagesDir, p.Name)
				l.Close()
				if err != nil {
					failures <- err
					return
				}
			}
		}()
	}
	for r := uint64(2); r <= 12; r++ {
		publish(t, p, r)
	}
	wg.Wait()
	close(failures)
	for err := range failures {
		t.Error(err)
	}
}
