package cli

import (
	"bytes"
	"slices"
	"testing"
	"testing/synctest"
	"time"
)

// Input that is faster than the VM waits for room, and none of it is lost. A VM
// that takes nothing ends the session.
func TestTypedInput(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		in, stop := newTypedInput(), make(chan struct{})
		paste := bytes.Repeat([]byte("0123456789"), 3*maxTyped/10)
		start := time.Now()
		done, sent := make(chan struct{}), make(chan struct{})
		var got []byte
		go func() {
			defer close(sent)
			in.send(done, 4<<10, func(b []byte) error {
				time.Sleep(typedStall / 100) // slow, but it goes on
				got = append(got, b...)
				return nil
			})
		}()
		for b := range slices.Chunk(paste, 1000) {
			if !in.add(b, stop) {
				t.Fatalf("a slow VM ended the session after %s", time.Since(start))
			}
		}
		close(done) // what waits still goes out
		<-sent
		if !bytes.Equal(got, paste) {
			t.Errorf("the VM got %d bytes, want %d", len(got), len(paste))
		}

		in = newTypedInput()
		start = time.Now()
		if !in.add(make([]byte, maxTyped), stop) || time.Since(start) > 0 {
			t.Error("input that fits waited")
		}
		if in.add([]byte("x"), stop) || time.Since(start) != typedStall {
			t.Errorf("a VM that takes nothing ended the session after %s", time.Since(start))
		}
		go func() { time.Sleep(time.Second); close(stop) }()
		if start = time.Now(); !in.add([]byte("x"), stop) || time.Since(start) != time.Second {
			t.Errorf("the end of the session took %s", time.Since(start))
		}
	})
}
