//go:build !linux && !darwin

package hostdisk

// Mounts has no probe here.
func (Local) Mounts() ([]Mount, error) { return nil, ErrUnsupported }

// Statfs has no probe here.
func (Local) Statfs(string) (Usage, error) { return Usage{}, ErrUnsupported }

// Dev has no probe here.
func (Local) Dev(string) (uint64, error) { return 0, ErrUnsupported }
