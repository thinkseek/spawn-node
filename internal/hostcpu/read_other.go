//go:build !linux && !darwin

package hostcpu

import "context"

func (s *Sampler) start(_ context.Context) {}

// ReadTenths has no CPU utilization probe on this platform.
func (s *Sampler) ReadTenths() (int64, error) { return 0, ErrUnsupported }
