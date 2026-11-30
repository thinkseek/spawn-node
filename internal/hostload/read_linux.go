//go:build linux

package hostload

import "os"

// ReadMilli samples the host's 1-minute load average from /proc/loadavg in
// milli-load (1.00 == 1000).
func ReadMilli() (int64, error) {
	b, err := os.ReadFile("/proc/loadavg")
	if err != nil {
		return 0, err
	}
	return ParseLoadavg(b)
}
