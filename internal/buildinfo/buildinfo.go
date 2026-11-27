// Package buildinfo names the build a spawn-node binary came from: the
// commit it was built at (stamped with -ldflags, else read from the Go
// toolchain's VCS stamp) and the daemon's version string.
//
// Release builds stamp the commit:
//
//	CGO_ENABLED=0 go build -trimpath \
//	  -ldflags "-s -w -X github.com/thinkseek/spawn-node/internal/buildinfo.BuildSHA=$(git rev-parse HEAD)" \
//	  ./cmd/spawn-node
package buildinfo

import (
	"runtime/debug"
	"strings"

	"github.com/thinkseek/spawn-node/proto"
)

// Version is the daemon's version string.
const Version = "0.1.0"

// BuildSHA is set at link time with
// -X github.com/thinkseek/spawn-node/internal/buildinfo.BuildSHA=<commit>.
// It stays empty in unstamped builds.
var BuildSHA string

// readBuildInfo is replaced by tests.
var readBuildInfo = debug.ReadBuildInfo

// SHA returns the commit this binary was built at: the -ldflags stamp when
// it is a valid build SHA, else the toolchain's vcs.revision setting when
// that is valid, else "". Upper-case hex is folded to lower case; anything
// else that fails proto.ValidBuildSHA is dropped, so a beat never carries a
// value the gateway would refuse.
func SHA() string {
	if s := strings.ToLower(strings.TrimSpace(BuildSHA)); proto.ValidBuildSHA(s) {
		return s
	}
	info, ok := readBuildInfo()
	if !ok || info == nil {
		return ""
	}
	for _, kv := range info.Settings {
		if kv.Key == "vcs.revision" {
			if s := strings.ToLower(kv.Value); proto.ValidBuildSHA(s) {
				return s
			}
			return ""
		}
	}
	return ""
}
