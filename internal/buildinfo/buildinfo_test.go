package buildinfo

import (
	"runtime/debug"
	"testing"

	"github.com/thinkseek/spawn-node/proto"
)

func withStamp(t *testing.T, stamp string, info *debug.BuildInfo, ok bool) {
	t.Helper()
	oldSHA, oldRead := BuildSHA, readBuildInfo
	t.Cleanup(func() { BuildSHA, readBuildInfo = oldSHA, oldRead })
	BuildSHA = stamp
	readBuildInfo = func() (*debug.BuildInfo, bool) { return info, ok }
}

func vcs(rev string) *debug.BuildInfo {
	return &debug.BuildInfo{Settings: []debug.BuildSetting{
		{Key: "vcs", Value: "git"},
		{Key: "vcs.revision", Value: rev},
		{Key: "vcs.modified", Value: "false"},
	}}
}

const full = "0123456789abcdef0123456789abcdef01234567"

func TestSHAPrefersLdflagsStamp(t *testing.T) {
	withStamp(t, "e3f8ca5", vcs(full), true)
	if got := SHA(); got != "e3f8ca5" {
		t.Fatalf("SHA() = %q, want the ldflags stamp", got)
	}
}

func TestSHAFoldsCaseOfStamp(t *testing.T) {
	withStamp(t, " ABCDEF0 ", nil, false)
	if got := SHA(); got != "abcdef0" {
		t.Fatalf("SHA() = %q, want abcdef0", got)
	}
}

func TestSHAFallsBackToVCSRevision(t *testing.T) {
	withStamp(t, "", vcs(full), true)
	if got := SHA(); got != full {
		t.Fatalf("SHA() = %q, want vcs.revision", got)
	}
}

func TestSHAInvalidStampFallsBack(t *testing.T) {
	withStamp(t, "not-a-sha", vcs(full), true)
	if got := SHA(); got != full {
		t.Fatalf("SHA() = %q, want vcs.revision after an invalid stamp", got)
	}
}

func TestSHAEmptyWithoutAnySource(t *testing.T) {
	for name, tc := range map[string]struct {
		info *debug.BuildInfo
		ok   bool
	}{
		"no build info":   {nil, false},
		"nil build info":  {nil, true},
		"no vcs settings": {&debug.BuildInfo{}, true},
		"bad revision":    {vcs("zz12345"), true},
		"short revision":  {vcs("abc123"), true},
	} {
		t.Run(name, func(t *testing.T) {
			withStamp(t, "", tc.info, tc.ok)
			if got := SHA(); got != "" {
				t.Fatalf("SHA() = %q, want empty", got)
			}
		})
	}
}

func TestVersionIsValidNodeVersion(t *testing.T) {
	if !validVersion(Version) {
		t.Fatalf("Version %q is not a valid node_version", Version)
	}
}

func validVersion(s string) bool { return s != "" && proto.ValidNodeVersion(s) }
