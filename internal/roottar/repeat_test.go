package roottar

import (
	"archive/tar"
	"bytes"
	"testing"
)

func TestArchiveWriteToRepeatable(t *testing.T) {
	raw := pack(t,
		tar.Header{Name: "bin", Typeflag: tar.TypeDir, Mode: 0o755},
		tar.Header{Name: "bin/app", Mode: 0o755, Size: 12},
		tar.Header{Name: "etc", Typeflag: tar.TypeDir, Mode: 0o755},
		tar.Header{Name: "etc/conf", Mode: 0o644, Size: 7},
	)
	a, err := prepare(t, send(raw), DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()

	var first, second bytes.Buffer
	n1, err := a.WriteTo(&first)
	if err != nil {
		t.Fatal(err)
	}
	n2, err := a.WriteTo(&second)
	if err != nil {
		t.Fatal(err)
	}
	if n1 != n2 || !bytes.Equal(first.Bytes(), second.Bytes()) {
		t.Fatalf("WriteTo not repeatable: %d vs %d bytes", n1, n2)
	}
}
