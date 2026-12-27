package agent

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"sync"
	"syscall"
	"time"

	"scuro/internal/systemlist"
)

// A machine whose root is its vault ("root": "vault" in workload.json) gets
// its system on its first start. The image carries only the list of what to
// install, so it stays small; the packages come from the software sources
// the list names, through the router and the VM's policy like any other
// download, and each one must match the size and SHA-256 the list gives. The
// list is inside the signed, verity-protected image: what a machine installs
// is decided when the image is built and signed, never by a mirror.
//
// systemDir is where the image keeps its system list; tests point it
// elsewhere.
var systemDir = systemlist.Dir

// Shared by installer commands and administration inside the installed OS.
const systemPath = "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

// Where an installed system records itself, relative to the machine's root.
const (
	systemInstalledMark  = "var/lib/scuro/system-installed"
	systemInstallingMark = ".scuro-installing"
	debCacheDir          = systemlist.DebCache
)

// systemClient makes HTTPS requests through the router, trusting the roots
// in bundle (the system's, plus the router's inspection CA when the policy
// reads these downloads).
func systemClient(up Upstream, bundle []byte) (*http.Client, error) {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(bundle) {
		return nil, errors.New("system: no CA certificates to check the software sources with")
	}
	tr := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			n, err := strconv.Atoi(port)
			if err != nil {
				return nil, err
			}
			return up(host, n)
		},
		TLSClientConfig:       &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout:   30 * time.Second,
		ResponseHeaderTimeout: time.Minute,
		MaxIdleConnsPerHost:   4,
		DisableCompression:    true,
	}
	return &http.Client{Transport: tr, Timeout: 15 * time.Minute}, nil
}

// fetchPackage downloads p from the first software source that serves a copy
// with the listed size and SHA-256, into root+p.Dest. Nothing else is kept:
// a wrong copy is deleted and the next source is tried.
func fetchPackage(ctx context.Context, c *http.Client, sources []string, p systemlist.Package, root string) error {
	dest := filepath.Join(root, p.Dest)
	var errs []error
	// A failed round (the router limits how fast a VM may ask one host, and
	// mirrors drop connections) is tried again after a pause. A wrong copy
	// is deleted each time, so only a matching one is ever kept.
	for _, wait := range fetchRetryWaits {
		errs = errs[:0]
		for _, s := range sources {
			err := fetchFrom(ctx, c, s, p, dest)
			if err == nil {
				return nil
			}
			errs = append(errs, fmt.Errorf("%s: %w", systemlist.SourceHost(s), err))
			if ctx.Err() != nil {
				return fmt.Errorf("%s %s: %w", p.Name, p.Version, errors.Join(errs...))
			}
		}
		select {
		case <-time.After(wait):
		case <-ctx.Done():
		}
	}
	return fmt.Errorf("%s %s: %w", p.Name, p.Version, errors.Join(errs...))
}

func fetchFrom(ctx context.Context, c *http.Client, source string, p systemlist.Package, dest string) error {
	u, err := url.Parse(source)
	if err != nil {
		return err
	}
	u.Path = path.Join(u.Path, p.Filename)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return err
	}
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %s", resp.Status)
	}
	part := dest + ".part"
	f, err := os.OpenFile(part, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	h := sha256.New()
	// Not synced: an install that is cut short starts again from nothing.
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, p.Size+1))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	switch {
	case err != nil:
	case n != p.Size:
		err = fmt.Errorf("got %d bytes, the list says %d", n, p.Size)
	case hex.EncodeToString(h.Sum(nil)) != p.SHA256:
		err = errors.New("SHA-256 does not match the list")
	}
	if err != nil {
		os.Remove(part)
		return err
	}
	return os.Rename(part, dest)
}

// fetchRetryWaits are the pauses between rounds over the software sources.
var fetchRetryWaits = []time.Duration{3 * time.Second, 10 * time.Second, 0}

// fetchPackages downloads every package, a few at a time.
func fetchPackages(ctx context.Context, c *http.Client, sources []string, pkgs []systemlist.Package, root string) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	work := make(chan systemlist.Package)
	var (
		mu    sync.Mutex
		first error
		wg    sync.WaitGroup
	)
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for p := range work {
				if err := fetchPackage(ctx, c, sources, p, root); err != nil {
					mu.Lock()
					if first == nil {
						first = err
						cancel()
					}
					mu.Unlock()
				}
			}
		}()
	}
	for _, p := range pkgs {
		select {
		case work <- p:
		case <-ctx.Done():
		}
	}
	close(work)
	wg.Wait()
	if first == nil && ctx.Err() != nil {
		first = ctx.Err()
	}
	return first
}

// readLimited reads a regular file of at most limit bytes. A machine's own
// files may be links, but a pipe or an endless device must not hold up its start.
func readLimited(p string, limit int64) ([]byte, error) {
	f, err := os.OpenFile(p, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if st, err := f.Stat(); err != nil {
		return nil, err
	} else if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", p)
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("%s is over %d bytes", p, limit)
	}
	return b, nil
}
