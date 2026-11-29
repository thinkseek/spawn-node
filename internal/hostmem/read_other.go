//go:build !linux && !darwin

package hostmem

// Read has no probe here.
func Read() (Sample, error) { return Sample{}, ErrUnsupported }
