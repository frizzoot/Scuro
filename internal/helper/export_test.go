package helper

import (
	"os"
	"sort"
	"strings"

	"scuro/internal/policy"
)

// reserve claims resources for a VM owned by root.
func (s *Server) reserve(p *policy.Policy) (*running, error) { return s.reserveStart(p, 0, false, "") }

// unreserve releases everything reserve claimed.
func (s *Server) unreserve(r *running) { s.releaseReservation(r, true, true) }

// List returns the marked cards.
func (d dirtyMarks) List() []string {
	ents, _ := os.ReadDir(d.dir)
	var out []string
	for _, e := range ents {
		out = append(out, strings.ReplaceAll(e.Name(), "_", ":"))
	}
	sort.Strings(out)
	return out
}
