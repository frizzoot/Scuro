package translation

import (
	"bytes"
	"testing"
)

// The translator and the file about it come out of an image that somebody built.
func FuzzTranslator(f *testing.F) {
	f.Add(program(62, 2, 1))
	f.Add(program(62, 3, 3))
	f.Add([]byte(`{"version":1,"programs":"arm64","interpreter":"/usr/bin/qemu-aarch64","sha256":"` + string(bytes.Repeat([]byte("a"), 64)) + `"}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		r := bytes.NewReader(data)
		if sum, err := Digest(r, r.Size()); (err == nil) != hashRE.MatchString(sum) {
			t.Fatalf("digest %q, %v", sum, err)
		}
		if file, err := Parse(data); err == nil && (file.Interpreter != Interpreter || file.Programs != Arch || !hashRE.MatchString(file.SHA256)) {
			t.Fatalf("%+v", file)
		}
	})
}
