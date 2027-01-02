package dashboard

import (
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"scuro/internal/daemon"
	"scuro/internal/helperipc"
)

// fakeStream gives the records that the test sends. Closing recs ends the
// connection.
type fakeStream struct {
	recs   chan helperipc.WatchRecord
	closed chan struct{}
}

func (f *fakeStream) Next() (helperipc.WatchRecord, error) {
	select {
	case r, ok := <-f.recs:
		if ok {
			return r, nil
		}
		return r, errors.New("connection reset")
	case <-f.closed:
		return helperipc.WatchRecord{}, errors.New("closed")
	}
}

func (f *fakeStream) Close() error {
	select {
	case <-f.closed:
	default:
		close(f.closed)
	}
	return nil
}

// fakeService answers each try to open a stream with the next of answers, an
// error or a *fakeStream, and then with the last one again.
type fakeService struct {
	answers []any
	opened  []string // the boots asked for
	at      []time.Time
}

func (f *fakeService) open(name, instance string) (liveSource, error) {
	a := f.answers[min(len(f.opened), len(f.answers)-1)]
	f.opened, f.at = append(f.opened, name+" "+instance), append(f.at, time.Now())
	if err, ok := a.(error); ok {
		return nil, err
	}
	return a.(*fakeStream), nil
}

func newFakeStream() *fakeStream {
	return &fakeStream{recs: make(chan helperipc.WatchRecord), closed: make(chan struct{})}
}

func liveStatusOf(t *testing.T, r *liveReader) liveStatus {
	t.Helper()
	synctest.Wait()
	st, ok := r.status()
	if !ok {
		t.Fatal("no boot is read")
	}
	return st
}

func TestLiveReader(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		one, two := newFakeStream(), newFakeStream()
		down := errors.New("no such socket")
		svc := &fakeService{answers: []any{one, down, down, two}}
		r := newLiveReader(svc.open)
		if _, ok := r.status(); ok {
			t.Error("a status without a boot")
		}
		r.follow("web", "boot-1")
		r.follow("web", "boot-1") // the same again changes nothing
		if st := liveStatusOf(t, r); st.phase != liveOpening || len(svc.opened) != 1 {
			t.Fatalf("before the first record: %+v, opened %v", st, svc.opened)
		}
		one.recs <- helperipc.WatchRecord{Record: helperipc.WatchSnapshot, VM: &helperipc.WatchVM{State: "running"},
			Budget: &helperipc.WatchBudget{State: "ok"}, Network: &helperipc.WatchNetwork{}}
		first := time.Now()
		if st := liveStatusOf(t, r); st.phase != liveOn || st.rec.VM.State != "running" || !st.at.Equal(first) {
			t.Fatalf("snapshot: %+v", st)
		}
		<-r.changed
		// A change has only what changed. The rest stays.
		one.recs <- helperipc.WatchRecord{Record: helperipc.WatchUpdate, VM: &helperipc.WatchVM{State: "paused"}}
		if st := liveStatusOf(t, r); st.rec.VM.State != "paused" || st.rec.Budget == nil || st.rec.Network == nil {
			t.Fatalf("change: %+v", st.rec)
		}
		// Lost: the values stay, and the connection is tried again, slower
		// each time.
		close(one.recs)
		if st := liveStatusOf(t, r); st.phase != liveLost || st.rec.VM == nil {
			t.Fatalf("lost: %+v", st)
		}
		time.Sleep(time.Minute)
		if st := liveStatusOf(t, r); len(svc.opened) != 4 || st.phase != liveLost {
			t.Fatalf("opened %v, %+v", svc.opened, st)
		}
		if a, b, c := svc.at[1].Sub(svc.at[0]), svc.at[2].Sub(svc.at[1]), svc.at[3].Sub(svc.at[2]); a != liveRetry || b != 2*liveRetry || c != 4*liveRetry {
			t.Errorf("waits: %v %v %v", a, b, c)
		}
		// A snapshot leaves nothing of the earlier connection.
		two.recs <- helperipc.WatchRecord{Record: helperipc.WatchSnapshot, VM: &helperipc.WatchVM{State: "running"}}
		if st := liveStatusOf(t, r); st.phase != liveOn || st.rec.Budget != nil {
			t.Fatalf("second snapshot: %+v", st)
		}
		two.recs <- helperipc.WatchRecord{Record: helperipc.WatchEnded, End: &helperipc.WatchEnd{Reason: helperipc.WatchStopped}}
		if st := liveStatusOf(t, r); st.phase != liveOver || st.rec.VM == nil {
			t.Fatalf("ended: %+v", st)
		}
		time.Sleep(time.Hour)
		synctest.Wait()
		if len(svc.opened) != 4 {
			t.Errorf("a boot that ended is opened again: %v", svc.opened)
		}
	})
}

// Another boot, or none, ends the stream before it.
func TestLiveReaderFollowsOneBoot(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		one, two := newFakeStream(), newFakeStream()
		svc := &fakeService{answers: []any{one, two}}
		r := newLiveReader(svc.open)
		r.follow("web", "boot-1")
		synctest.Wait()
		r.follow("web", "boot-2")
		synctest.Wait()
		select {
		case <-one.closed:
		default:
			t.Error("the first stream is open still")
		}
		if st := liveStatusOf(t, r); st.phase != liveOpening || len(svc.opened) != 2 || svc.opened[1] != "web boot-2" {
			t.Errorf("%+v, opened %v", st, svc.opened)
		}
		r.follow("", "")
		synctest.Wait()
		select {
		case <-two.closed:
		default:
			t.Error("the second stream is open still")
		}
		if _, ok := r.status(); ok {
			t.Error("a status after the end")
		}
	}) // synctest fails when a goroutine is left
}

func TestLiveReaderRefusals(t *testing.T) {
	no := func(s string) error { return &daemon.WatchRefusedError{Msg: s} }
	starting := no(`VM web` + helperipc.NoWatchText)
	for _, c := range []struct {
		name    string
		answers []any
		want    livePhase
		opened  int
	}{
		{"an older service", []any{no(`unknown op "watch"`)}, liveRefused, 1},
		{"another boot runs", []any{no("web" + helperipc.OtherBootText + "boot-1")}, liveOver, 1},
		{"a user without access", []any{daemon.ErrCLIUserDenied}, liveRefused, 1},
		{"the VM still starts", []any{starting, starting, nil}, liveOpening, 3},
	} {
		synctest.Test(t, func(t *testing.T) {
			svc := &fakeService{answers: c.answers}
			if last := len(c.answers) - 1; c.answers[last] == nil {
				c.answers[last] = newFakeStream() // made inside the bubble
			}
			r := newLiveReader(svc.open)
			r.follow("web", "boot-1")
			time.Sleep(time.Minute)
			if st := liveStatusOf(t, r); st.phase != c.want || len(svc.opened) != c.opened {
				t.Errorf("%s: %+v, opened %d times", c.name, st, len(svc.opened))
			}
			r.follow("", "")
		})
	}
}
