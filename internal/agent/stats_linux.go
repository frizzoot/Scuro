//go:build linux

package agent

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"

	"scuro/internal/proto"
)

func collectStats() (*proto.StatsReply, error) {
	rep := &proto.StatsReply{}
	stat, err := os.ReadFile("/proc/stat")
	if err != nil {
		return nil, err
	}
	busy, total, err := parseCPUStat(stat)
	if err != nil {
		return nil, err
	}
	rep.CPUPercent = cpu.percent(time.Now(), busy, total)
	mi, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return nil, err
	}
	rep.MemTotalMiB, rep.MemUsedMiB, err = parseMeminfo(mi)
	if err != nil {
		return nil, err
	}
	rep.ScratchTotal, rep.ScratchUsed = diskUse("/scratch")
	rep.VaultTotal, rep.VaultUsed = diskUse("/vault")
	if ec := execCtx.Load(); ec != nil && ec.machine {
		// The vault is now the root, so the ordinary separate-device
		// guard in diskUse would deliberately report zero for it.
		rep.VaultTotal, rep.VaultUsed = filesystemUse("/")
	}
	rep.NetCheck = NetCheckResult()
	return rep, nil
}

// parseCPUStat reads the aggregate "cpu" line: busy is everything but idle
// and iowait.
func parseCPUStat(b []byte) (busy, total uint64, err error) {
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 5 || f[0] != "cpu" {
			continue
		}
		var v [8]uint64
		for i := 0; i < len(v) && i+1 < len(f); i++ {
			if v[i], err = strconv.ParseUint(f[i+1], 10, 64); err != nil {
				return 0, 0, err
			}
		}
		// user nice system idle iowait irq softirq steal
		for _, x := range v {
			total += x
		}
		return total - v[3] - v[4], total, nil
	}
	return 0, 0, fmt.Errorf("no cpu line in /proc/stat")
}

// parseMeminfo returns total and used (total - MemAvailable) in MiB.
func parseMeminfo(b []byte) (total, used int64, err error) {
	var tot, avail int64 = -1, -1
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 2 {
			continue
		}
		switch f[0] {
		case "MemTotal:":
			tot, _ = strconv.ParseInt(f[1], 10, 64)
		case "MemAvailable:":
			avail, _ = strconv.ParseInt(f[1], 10, 64)
		}
	}
	if tot <= 0 || avail < 0 || avail > tot {
		return 0, 0, fmt.Errorf("unusable /proc/meminfo")
	}
	return tot >> 10, (tot - avail) >> 10, nil
}

// diskUse reports the size and use of the filesystem mounted at dir, in MiB,
// or zeros when nothing is mounted there (the directory is then just a part
// of the root filesystem).
func diskUse(dir string) (total, used int64) {
	var st, root syscall.Stat_t
	if syscall.Stat(dir, &st) != nil || syscall.Stat("/", &root) != nil || st.Dev == root.Dev {
		return 0, 0
	}
	return filesystemUse(dir)
}

func filesystemUse(dir string) (total, used int64) {
	var fs syscall.Statfs_t
	if syscall.Statfs(dir, &fs) != nil {
		return 0, 0
	}
	bs := int64(fs.Bsize)
	return int64(fs.Blocks) * bs >> 20, int64(fs.Blocks-fs.Bfree) * bs >> 20
}
