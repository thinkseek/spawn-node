//go:build linux

package hostcpu

import (
	"context"
	"os"
)

func (s *Sampler) start(_ context.Context) {
	if s.readProcStat == nil {
		s.readProcStat = func() (string, error) {
			b, err := os.ReadFile("/proc/stat")
			return string(b), err
		}
	}
	_, _ = s.sampleProcStat()
}

// ReadTenths samples Linux /proc/stat and returns busy CPU in tenths of a
// percent (0..=1000) since the prior sample.
func (s *Sampler) ReadTenths() (int64, error) {
	if s.readProcStat == nil {
		s.readProcStat = func() (string, error) {
			b, err := os.ReadFile("/proc/stat")
			return string(b), err
		}
	}
	return s.sampleProcStat()
}
