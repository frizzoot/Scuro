package cli

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"scuro/internal/app"
	"scuro/internal/policy"
)

// A policy is prepared before conversion, then published only after a successful
// install. Default publication is atomic and exclusive, including when another
// importer or editor creates the destination after preflight.
type ociPolicyPlan struct {
	path, temp                 string
	enabled, replace, preserve bool
}

func planOCIPolicy(path string, pol *policy.Policy, enabled, replace bool) (*ociPolicyPlan, error) {
	p := &ociPolicyPlan{path: path, enabled: enabled, replace: replace}
	if !enabled {
		return p, nil
	}
	if fi, err := os.Lstat(path); err == nil {
		if !fi.Mode().IsRegular() {
			return nil, fmt.Errorf("policy %s is not a regular file", path)
		}
		if !replace {
			p.preserve = true
			return p, nil
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	data, err := app.MarshalPolicy(pol)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".import-oci-policy-*")
	if err != nil {
		return nil, fmt.Errorf("prepare policy %s: %w", path, err)
	}
	p.temp = f.Name()
	_, err = f.Write(data)
	if err == nil {
		err = f.Chmod(0o644)
	}
	if err == nil {
		err = f.Sync()
	}
	err = errors.Join(err, f.Close())
	if err != nil {
		p.close()
		return nil, err
	}
	return p, nil
}

func (p *ociPolicyPlan) close() {
	if p.temp != "" {
		os.Remove(p.temp)
	}
}

func (p *ociPolicyPlan) description() string {
	switch {
	case !p.enabled:
		return "None written"
	case p.preserve:
		return "Preserve " + p.path + " (existing permissions and sizes)"
	case p.replace:
		return "Replace " + p.path + " with a no-network starting policy"
	default:
		return "Create " + p.path + " with no network access"
	}
}

func (p *ociPolicyPlan) publish() (bool, error) {
	if !p.enabled {
		return false, nil
	}
	if p.preserve {
		fi, err := os.Lstat(p.path)
		if err != nil {
			return false, err
		}
		if !fi.Mode().IsRegular() {
			return false, fmt.Errorf("policy %s is no longer a regular file", p.path)
		}
		return false, nil
	}
	if p.replace {
		return true, os.Rename(p.temp, p.path)
	}
	if err := os.Link(p.temp, p.path); err != nil {
		if errors.Is(err, os.ErrExist) {
			fi, statErr := os.Lstat(p.path)
			if statErr != nil {
				return false, statErr
			}
			if fi.Mode().IsRegular() {
				return false, nil
			}
		}
		return false, err
	}
	return true, nil
}
