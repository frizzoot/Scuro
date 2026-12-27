package agent

import (
	"os"
	"syscall"
	"time"
	"unsafe"
)

// ClockInterval is how often the agent compares the clocks.
const ClockInterval = 10 * time.Second

const (
	clockDevice = "/dev/rtc0"
	rtcReadTime = 0x80247009 // RTC_RD_TIME

	// The hardware clock counts whole seconds, so a smaller step has no use.
	clockTolerance = 2 * time.Second
)

// KeepClock corrects the clock of the guest when it is not the one of the host.
// The guest kernel reads the time once at boot. It does not see that the host
// slept or that the VM was paused, and its clock would stay behind by that time.
// QEMU's hardware clock always shows the time of the host.
func KeepClock(interval time.Duration) {
	f, err := os.Open(clockDevice)
	if err != nil {
		return // a kernel without the driver
	}
	defer f.Close()
	c := guestClock{
		hardware: func() (time.Time, error) { return readRTC(f) },
		now:      time.Now,
		sleep:    time.Sleep,
		set: func(t time.Time) error {
			tv := syscall.NsecToTimeval(t.UnixNano())
			return syscall.Settimeofday(&tv)
		},
	}
	failed := false
	for {
		by, err := c.correct()
		if err != nil && !failed {
			Logf("clock: cannot follow the host: %v", err)
		} else if by != 0 {
			Logf("clock: corrected by %v to the time of the host", by.Round(time.Second))
		}
		failed = err != nil
		time.Sleep(interval)
	}
}

type guestClock struct {
	hardware func() (time.Time, error)
	now      func() time.Time
	set      func(time.Time) error
	sleep    func(time.Duration)
}

// correct sets the clock when it is off, and returns by how much it was.
func (c guestClock) correct() (time.Duration, error) {
	hw, err := c.hardware()
	if err != nil {
		return 0, err
	}
	if c.off(hw).Abs() < clockTolerance {
		return 0, nil
	}
	// The next second starts when the hardware clock changes.
	for range 150 {
		c.sleep(10 * time.Millisecond)
		next, err := c.hardware()
		if err != nil {
			return 0, err
		}
		if next.Equal(hw) {
			continue
		}
		by := c.off(next)
		if by.Abs() < clockTolerance {
			return 0, nil
		}
		return by, c.set(next)
	}
	return 0, os.ErrDeadlineExceeded
}

// off is how far the clock is behind hw. Round removes the monotonic reading,
// which would hide a step of the clock.
func (c guestClock) off(hw time.Time) time.Duration { return hw.Sub(c.now().Round(0)) }

// readRTC reads the hardware clock, which QEMU keeps in UTC.
func readRTC(f *os.File) (time.Time, error) {
	var tm [9]int32 // struct rtc_time
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), rtcReadTime, uintptr(unsafe.Pointer(&tm))); e != 0 {
		return time.Time{}, os.NewSyscallError("RTC_RD_TIME", e)
	}
	return time.Date(int(tm[5])+1900, time.Month(tm[4]+1), int(tm[3]), int(tm[2]), int(tm[1]), int(tm[0]), 0, time.UTC), nil
}
