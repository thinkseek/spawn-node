//go:build !linux

package sandbox

// MountProbeHelper mirrors the linux probe's helper name so test binaries
// can route the subcommand on every platform; non-linux builds never run
// namespace tests (they carry linux build tags).
const MountProbeHelper = "mount-probe"

// RunMountProbe is unused off Linux.
func RunMountProbe() int { return 0 }

// ProbeUnprivilegedMount is unused off Linux; the namespace launcher does
// not exist there.
func ProbeUnprivilegedMount() error { return nil }
