package agent

import "testing"

func TestWorkloadRejectsTruncatedCredentials(t *testing.T) {
	for _, raw := range []int64{-1, 0, 4294967295, 4294967296, 8589934592} {
		id := int(raw)
		if int64(id) != raw {
			continue
		}
		for _, w := range []Workload{
			{Argv: []string{"/bin/true"}, UID: id, GID: 1000},
			{Argv: []string{"/bin/true"}, UID: 1000, GID: id},
		} {
			if _, err := StartWorkload(&w); err == nil {
				t.Fatalf("invalid credentials reached launch: uid=%d gid=%d", w.UID, w.GID)
			}
		}
	}
	if err := (&Workload{Argv: []string{"/bin/true"}, UID: 1000, GID: 1000}).validate(); err != nil {
		t.Fatal(err)
	}
}
