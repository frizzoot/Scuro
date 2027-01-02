package helper

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"scuro/internal/helperipc"
	"scuro/internal/imagesig"
	"strings"
	"testing"
)

func TestNativeImagePinBeforeProvisioning(t *testing.T) {
	s := testServer(t)
	writeImage(t, s.cfg.ImagesDir, goodManifest)
	keys := t.TempDir()
	os.Chmod(keys, 0o755)
	os.WriteFile(filepath.Join(keys, "review.pub"), imagesig.MarshalPublic(testKey.pub), 0o644)
	s.cfg.ImageKeysDir, s.cfg.NoTPM = keys, true
	s.slots[0] = true // Stop matching starts at reservation; never launch anything.
	sum := sha256.Sum256([]byte(goodManifest))
	for _, tc := range []struct{ digest, want string }{
		{"sha256:" + strings.Repeat("0", 64), "does not allow this image"},
		{fmt.Sprintf("sha256:%x", sum), "no free VM slots"},
	} {
		doc := strings.Replace(cpuPolicy, `"min_tier":"native"`, `"min_tier":"native","digests":["`+tc.digest+`"]`, 1)
		_, err := s.start(helperipc.Request{Policy: doc, Image: "base", Owner: 1000})
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("digest %s: %v, want %s", tc.digest, err, tc.want)
		}
	}
}
