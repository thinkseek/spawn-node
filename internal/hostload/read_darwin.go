//go:build darwin

package hostload

import (
	"encoding/binary"
	"fmt"
	"syscall"

	"github.com/thinkseek/spawn-node/proto"
)

// ReadMilli samples Darwin's vm.loadavg struct ({ uint32 ldavg[3]; [4]byte pad;
// uint64 fscale; }) via sysctl in milli-load (1.00 == 1000).
func ReadMilli() (int64, error) {
	raw, err := syscall.Sysctl("vm.loadavg")
	if err != nil {
		return 0, err
	}
	// Go's syscall.Sysctl trims a single trailing NUL byte from the 24-byte
	// little-endian struct (whose final field is uint64 fscale).
	if len(raw) < 23 || len(raw) > 24 {
		return 0, fmt.Errorf("hostload: vm.loadavg is %d bytes", len(raw))
	}
	var b [24]byte
	copy(b[:], raw)
	ldavg0 := binary.LittleEndian.Uint32(b[0:4])
	fscale := binary.LittleEndian.Uint64(b[16:24])
	if fscale == 0 {
		return 0, fmt.Errorf("hostload: vm.loadavg fscale is 0")
	}
	milli := uint64(ldavg0) * 1000 / fscale
	return proto.WireSize(milli), nil
}
