package agent

import (
	"errors"
	"testing"
	"time"
)

func TestCorrectClock(t *testing.T) {
	start := time.Date(2026, 12, 27, 19, 44, 47, 300e6, time.UTC)
	for name, behind := range map[string]time.Duration{
		"same": 0, "a second": time.Second, "slept": 20 * time.Second, "a night": 8 * time.Hour, "host set back": -time.Hour,
	} {
		host, guest, sets := start, start.Add(-behind), 0
		c := guestClock{
			hardware: func() (time.Time, error) { return host.Truncate(time.Second), nil },
			now:      func() time.Time { return guest },
			sleep:    func(d time.Duration) { host, guest = host.Add(d), guest.Add(d) },
			set:      func(to time.Time) error { guest = to; sets++; return nil },
		}
		by, err := c.correct()
		if err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if want := behind.Abs() >= clockTolerance; want != (sets == 1) || want != (by != 0) {
			t.Errorf("%s: set %d times, corrected by %v", name, sets, by)
		}
		if off := host.Sub(guest).Abs(); sets == 1 && off > 20*time.Millisecond {
			t.Errorf("%s: still off by %v", name, off)
		}
		if by, err := c.correct(); by != 0 || err != nil {
			t.Errorf("%s: again by %v, %v", name, by, err)
		}
	}

	stuck := guestClock{
		hardware: func() (time.Time, error) { return start, nil },
		now:      func() time.Time { return start.Add(-time.Hour) },
		sleep:    func(time.Duration) {},
		set:      func(time.Time) error { t.Error("set from a clock that does not run"); return nil },
	}
	if _, err := stuck.correct(); err == nil {
		t.Error("no error for a clock that does not run")
	}
	broken := errors.New("broken")
	stuck.hardware = func() (time.Time, error) { return time.Time{}, broken }
	if _, err := stuck.correct(); !errors.Is(err, broken) {
		t.Error(err)
	}
}
