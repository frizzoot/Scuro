package main

import (
	"context"
	"strings"
	"testing"
)

// A list without the image that a release ships must not look like a full one.
func TestMissingImageIsAnError(t *testing.T) {
	dir := t.TempDir()
	_, _, err := imageComponent(context.Background(), dir, "debian", t.TempDir(), false)
	if err == nil || !strings.Contains(err.Error(), "debian image is not in "+dir) {
		t.Fatalf("got %v", err)
	}
}
