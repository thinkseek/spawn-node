// Package hostcpu samples true host CPU busy percentage in tenths of a percent
// (0..=1000, where 1000 == 100.0%) without cgo or third-party dependencies.
package hostcpu

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ErrUnsupported is returned on platforms without a CPU busy sampler.
var ErrUnsupported = errors.New("hostcpu: no cpu probe on this platform")

// ErrWarmup is returned until the first interval delta or background sample is ready.
var ErrWarmup = errors.New("hostcpu: waiting for initial cpu sample")

const (
	maxTenths        int64 = 1000
	minLinuxInterval       = time.Second
	darwinRefreshGap       = 15 * time.Second
	darwinStaleLimit       = 60 * time.Second
	darwinCmdTimeout       = 3 * time.Second
)

// ParseProcStat parses Linux /proc/stat's aggregate "cpu " line into
// (total, idle) jiffies, matching Spawn's control-plane sampler (first 8
// columns summed for total; idle + iowait for idle).
func ParseProcStat(raw string) (total, idle uint64, ok bool) {
	for _, line := range strings.Split(raw, "\n") {
		if !strings.HasPrefix(line, "cpu ") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 5 {
			return 0, 0, false
		}
		vals := fields[1:]
		if len(vals) > 8 {
			vals = vals[:8]
		}
		var nums [8]uint64
		for i, f := range vals {
			v, err := strconv.ParseUint(f, 10, 64)
			if err != nil {
				return 0, 0, false
			}
			nums[i] = v
			total += v
		}
		idle = nums[3]
		if len(vals) >= 5 {
			idle += nums[4]
		}
		return total, idle, true
	}
	return 0, 0, false
}

// DeltaTenths converts two cumulative (total, idle) snapshots into rounded
// busy tenths of a percent in [0, 1000].
func DeltaTenths(prevTotal, prevIdle, currTotal, currIdle uint64) (int64, bool) {
	if currTotal <= prevTotal || currIdle < prevIdle {
		return 0, false
	}
	dt := currTotal - prevTotal
	didle := currIdle - prevIdle
	var busy uint64
	if didle < dt {
		busy = dt - didle
	}
	tenths := int64((busy*1000 + dt/2) / dt)
	if tenths > maxTenths {
		tenths = maxTenths
	}
	return tenths, true
}

// ParseDarwinIostat parses `iostat -C -n 0 -w 1 -c 2` output and returns the
// second (interval) row's busy CPU in tenths of a percent (0..=1000).
// The first numeric row is boot-time average and is intentionally ignored.
func ParseDarwinIostat(raw string) (int64, bool) {
	var dataRows int
	var lastBusy int64
	for _, line := range strings.Split(raw, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		us, err1 := strconv.ParseInt(fields[0], 10, 64)
		sy, err2 := strconv.ParseInt(fields[1], 10, 64)
		id, err3 := strconv.ParseInt(fields[2], 10, 64)
		if err1 != nil || err2 != nil || err3 != nil {
			continue
		}
		if us < 0 || us > 100 || sy < 0 || sy > 100 || id < 0 || id > 100 {
			continue
		}
		sum := us + sy + id
		if sum < 95 || sum > 105 {
			continue
		}
		dataRows++
		busy := (100 - id) * 10
		if busy < 0 {
			busy = 0
		}
		if busy > maxTenths {
			busy = maxTenths
		}
		lastBusy = busy
	}
	if dataRows < 2 {
		return 0, false
	}
	return lastBusy, true
}

type samplerState uint8

const (
	samplerInit     samplerState = iota // no sample yet
	samplerBaseline                     // Linux /proc/stat baseline captured, awaiting first delta
	samplerReady                        // valid lastTenths cached
)

// Sampler maintains non-blocking true CPU utilization readings across beats.
type Sampler struct {
	mu         sync.Mutex
	state      samplerState
	prevTotal  uint64
	prevIdle   uint64
	prevAt     time.Time
	lastTenths int64
	lastAt     time.Time

	readProcStat func() (string, error)
	now          func() time.Time
}

// NewSampler creates and starts a platform CPU sampler bound to ctx.
func NewSampler(ctx context.Context) *Sampler {
	s := &Sampler{now: time.Now}
	s.start(ctx)
	return s
}

func (s *Sampler) nowTime() time.Time {
	if s.now != nil {
		return s.now()
	}
	return time.Now()
}

func (s *Sampler) sampleProcStat() (int64, error) {
	raw, err := s.readProcStat()
	if err != nil {
		return 0, err
	}
	total, idle, ok := ParseProcStat(raw)
	if !ok {
		return 0, errors.New("hostcpu: invalid /proc/stat")
	}
	now := s.nowTime()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state == samplerInit {
		s.state = samplerBaseline
		s.prevTotal = total
		s.prevIdle = idle
		s.prevAt = now
		return 0, ErrWarmup
	}
	if s.state == samplerReady && now.Sub(s.prevAt) < minLinuxInterval {
		return s.lastTenths, nil
	}
	tenths, ok := DeltaTenths(s.prevTotal, s.prevIdle, total, idle)
	s.prevTotal = total
	s.prevIdle = idle
	s.prevAt = now
	if !ok {
		if s.state == samplerReady {
			return s.lastTenths, nil
		}
		return 0, ErrWarmup
	}
	s.state = samplerReady
	s.lastTenths = tenths
	s.lastAt = now
	return tenths, nil
}
