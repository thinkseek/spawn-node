//go:build darwin

package hostcpu

import (
	"context"
	"errors"
	"os/exec"
	"time"
)

func readDarwinOnce(parent context.Context) (int64, error) {
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithTimeout(parent, darwinCmdTimeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/usr/sbin/iostat", "-C", "-n", "0", "-w", "1", "-c", "2").Output()
	if err != nil {
		return 0, err
	}
	tenths, ok := ParseDarwinIostat(string(out))
	if !ok {
		return 0, errors.New("hostcpu: invalid iostat output")
	}
	return tenths, nil
}

func (s *Sampler) refreshDarwin(ctx context.Context) {
	tenths, err := readDarwinOnce(ctx)
	if err != nil {
		return
	}
	now := s.nowTime()
	s.mu.Lock()
	s.state = samplerReady
	s.lastTenths = tenths
	s.lastAt = now
	s.mu.Unlock()
}

func (s *Sampler) start(ctx context.Context) {
	if ctx == nil {
		return
	}
	go func() {
		s.refreshDarwin(ctx)
		t := time.NewTicker(darwinRefreshGap)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				s.refreshDarwin(ctx)
			}
		}
	}()
}

// ReadTenths returns the latest non-blocking cached Darwin CPU busy reading
// in tenths of a percent (0..=1000).
func (s *Sampler) ReadTenths() (int64, error) {
	now := s.nowTime()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state != samplerReady || now.Sub(s.lastAt) > darwinStaleLimit {
		return 0, ErrWarmup
	}
	return s.lastTenths, nil
}
