package imagepublish

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"scuro/internal/imagework"
)

type pausedCopy struct {
	source io.Reader
	reads  int
}

func (r *pausedCopy) Read(p []byte) (int, error) {
	r.reads++
	if r.reads == 3 {
		fmt.Println("copying")
		io.Copy(io.Discard, os.Stdin)
	}
	return r.source.Read(p)
}

func TestPublicationCrashChild(t *testing.T) {
	mode := os.Getenv("SCURO_PUBLICATION_CRASH")
	if mode == "" {
		return
	}
	p, _ := testPublisher(t)
	p.ImagesDir = os.Getenv("SCURO_PUBLICATION_ROOT")
	floor := filepath.Join(p.ImagesDir, "floor")
	p.Minimum = func() (uint64, error) { return 0, nil }
	p.RaiseMinimum = func(r uint64) error { return os.WriteFile(floor, []byte(fmt.Sprint(r)), 0o600) }
	publish(t, p, 1)
	if mode == "committing" {
		p.RaiseMinimum = func(uint64) error {
			fmt.Println("committing")
			io.Copy(io.Discard, os.Stdin)
			return errors.New("interrupted")
		}
	}
	var input io.Reader = bytes.NewReader(nativeBundle(t, 2, nil))
	if mode == "copying" {
		input = &pausedCopy{source: input}
	}
	p.Publish(input)
}

func TestPublicationProcessInterruption(t *testing.T) {
	for _, phase := range []string{"copying", "committing"} {
		t.Run(phase, func(t *testing.T) {
			root := t.TempDir()
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestPublicationCrashChild$")
			cmd.Env = append(os.Environ(), "SCURO_PUBLICATION_CRASH="+phase, "SCURO_PUBLICATION_ROOT="+root)
			input, err := cmd.StdinPipe()
			if err != nil {
				t.Fatal(err)
			}
			defer input.Close()
			out, err := cmd.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() { cmd.Process.Kill(); cmd.Wait() }()
			scanner := bufio.NewScanner(out)
			if !scanner.Scan() || scanner.Text() != phase {
				t.Fatal("publisher did not reach crash boundary")
			}
			active, err := imagework.Recover(root, imagework.Stage, "demo", false, nil)
			if err != nil || len(active) != 1 || active[0].State != "active" {
				t.Fatalf("active stage: %+v %v", active, err)
			}
			if err := cmd.Process.Kill(); err != nil {
				t.Fatal(err)
			}
			cmd.Wait()
			rows, err := imagework.Recover(root, imagework.Stage, "demo", false, nil)
			if err != nil || len(rows) != 1 {
				t.Fatal(rows, err)
			}
			wantState, wantManifest := "removed", `{"release":1}`
			if phase == "committing" {
				wantState, wantManifest = "retained", `{"release":2}`
			}
			if rows[0].State != wantState {
				t.Fatal(rows)
			}
			manifest, err := os.ReadFile(filepath.Join(root, "demo/manifest.json"))
			if err != nil || string(manifest) != wantManifest {
				t.Fatalf("installed generation changed: %s %v", manifest, err)
			}
			if data, err := os.ReadFile(filepath.Join(root, "floor")); err != nil || string(data) != "1" {
				t.Fatal("recovery changed the release floor", err)
			}
			if phase == "committing" {
				data, _ := os.ReadFile(filepath.Join(rows[0].Path, ".lease"))
				var rec imagework.Record
				json.Unmarshal(data, &rec)
				if rec.Digest != fmt.Sprintf("sha256:%x", sha256.Sum256(manifest)) {
					t.Fatal("intended generation was not recorded before exchange")
				}
				old, err := os.ReadFile(filepath.Join(rows[0].Path, "demo/manifest.json"))
				if err != nil || string(old) != `{"release":1}` {
					t.Fatal("uncertain exchange lost its original", err)
				}
				p, _ := testPublisher(t)
				p.ImagesDir = root
				p.Minimum = func() (uint64, error) {
					data, err := os.ReadFile(filepath.Join(root, "floor"))
					if err != nil {
						return 0, err
					}
					return strconv.ParseUint(strings.TrimSpace(string(data)), 10, 64)
				}
				p.RaiseMinimum = func(r uint64) error { return os.WriteFile(filepath.Join(root, "floor"), []byte(fmt.Sprint(r)), 0600) }
				if _, err := p.Reconcile(rows[0].Path, rec.Digest); err != nil {
					t.Fatal(err)
				}
				if data, _ := os.ReadFile(filepath.Join(root, "floor")); string(data) != "2" {
					t.Fatal("interrupted floor not reconciled")
				}
				if data, _ := os.ReadFile(filepath.Join(rows[0].Path, "demo/manifest.json")); string(data) != `{"release":1}` {
					t.Fatal("reconciliation lost original")
				}
			}
		})
	}
}

func TestPostCommitFailureRetainsWorkAndReportsPublication(t *testing.T) {
	p, _ := testPublisher(t)
	publish(t, p, 1)
	p.RaiseMinimum = func(uint64) error { return errors.New("record write failed") }
	committed, err := p.Publish(bytes.NewReader(nativeBundle(t, 2, nil)))
	if !committed || err == nil {
		t.Fatal("committed outcome hidden", committed, err)
	}
	rows, rerr := imagework.Recover(p.ImagesDir, imagework.Stage, "demo", false, nil)
	if rerr != nil || len(rows) != 1 || rows[0].State != "retained" {
		t.Fatal(rows, rerr)
	}
	if release, err := p.Validate(p.ImagesDir, "demo"); err != nil || release != 2 {
		t.Fatal("published image was rolled back", release, err)
	}
}
