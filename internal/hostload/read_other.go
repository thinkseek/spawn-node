//go:build !linux && !darwin

package hostload

// ReadMilli has no loadavg probe on this platform.
func ReadMilli() (int64, error) { return 0, ErrUnsupported }
