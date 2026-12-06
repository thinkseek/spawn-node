package proto

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestUpgradeWireShapeRoundTrip(t *testing.T) {
	// The exact JSON the node sends for an upgrading block must match the
	// Rust `Upgrade` struct field order/names (spawn-node-proto
	// heartbeat.rs): seq, state, build_sha, reason omitted when empty.
	up := &Upgrade{Seq: 7, State: UpgradeStateUpgrading, BuildSHA: "0123456789abcdef0123456789abcdef01234567"}
	raw, err := json.Marshal(up)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"seq":7,"state":"upgrading","build_sha":"0123456789abcdef0123456789abcdef01234567"}`
	if string(raw) != want {
		t.Fatalf("upgrading JSON = %s, want %s", raw, want)
	}

	rb := &Upgrade{Seq: 7, State: UpgradeStateRolledBack, BuildSHA: "abcdef0", Reason: UpgradeReasonNoBeat}
	raw, err = json.Marshal(rb)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"reason":"no_beat"`) {
		t.Fatalf("rolled-back JSON missing reason: %s", raw)
	}
	var back Upgrade
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatal(err)
	}
	if back != *rb {
		t.Fatalf("round trip = %+v, want %+v", back, *rb)
	}
}

func TestAckReleaseOmitemptyAndDecode(t *testing.T) {
	// An Ack without a release stays byte-shaped as before (omitempty).
	raw, err := json.Marshal(Ack{V: 1, ServerTimeMs: 1, NextBeatMs: 30000, LeaseTTLS: 90})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "release") {
		t.Fatalf("steady Ack must omit release: %s", raw)
	}

	offer := &Release{
		Seq:      7,
		Tag:      "v0.1.7",
		BuildSHA: strings.Repeat("a", 40),
		Assets: map[string]string{
			"linux/amd64": "sha256:" + strings.Repeat("b", 64),
			"linux/arm64": "sha256:" + strings.Repeat("c", 64),
		},
	}
	raw, err = json.Marshal(Ack{V: 1, Release: offer})
	if err != nil {
		t.Fatal(err)
	}
	var ack Ack
	if err := json.Unmarshal(raw, &ack); err != nil {
		t.Fatal(err)
	}
	if ack.Release == nil || ack.Release.Seq != 7 || ack.Release.Tag != "v0.1.7" {
		t.Fatalf("release not decoded: %+v", ack.Release)
	}
	if got := ack.Release.Assets["linux/amd64"]; got != "sha256:"+strings.Repeat("b", 64) {
		t.Fatalf("amd64 asset = %q", got)
	}
}

func TestValidateUpgradeGrammar(t *testing.T) {
	good := []*Upgrade{
		{Seq: 1, State: UpgradeStateUpgrading, BuildSHA: "abcdef0"},
		{Seq: MaxUpgradeSeq, State: UpgradeStateUpgrading, BuildSHA: strings.Repeat("0", 64)},
		{Seq: 7, State: UpgradeStateRolledBack, BuildSHA: "abcdef0123", Reason: UpgradeReasonFetchFailed},
		{Seq: 7, State: UpgradeStateRolledBack, BuildSHA: "abcdef0123", Reason: UpgradeReasonVerifyFailed},
		{Seq: 7, State: UpgradeStateRolledBack, BuildSHA: "abcdef0123", Reason: UpgradeReasonCrashLoop},
		{Seq: 7, State: UpgradeStateRolledBack, BuildSHA: "abcdef0123", Reason: UpgradeReasonNoBeat},
		nil,
	}
	for i, u := range good {
		if err := ValidateUpgrade(u); err != nil {
			t.Errorf("good[%d] %+v: %v", i, u, err)
		}
	}
	bad := []*Upgrade{
		{Seq: 0, State: UpgradeStateUpgrading, BuildSHA: "abcdef0"},
		{Seq: MaxUpgradeSeq + 1, State: UpgradeStateUpgrading, BuildSHA: "abcdef0"},
		{Seq: 7, State: "done", BuildSHA: "abcdef0"},
		{Seq: 7, State: UpgradeStateUpgrading, BuildSHA: "ABCDEF0"},
		{Seq: 7, State: UpgradeStateUpgrading, BuildSHA: "abc"},
		{Seq: 7, State: UpgradeStateRolledBack, BuildSHA: "abcdef0"}, // missing reason
		{Seq: 7, State: UpgradeStateRolledBack, BuildSHA: "abcdef0", Reason: "panic"},
	}
	for i, u := range bad {
		if err := ValidateUpgrade(u); err == nil {
			t.Errorf("bad[%d] %+v: want validation error", i, u)
		}
	}
}

func TestValidateReleaseGrammar(t *testing.T) {
	digest := "sha256:" + strings.Repeat("d", 64)
	good := []*Release{
		{Seq: 1, Tag: "v0.1.7", BuildSHA: strings.Repeat("a", 40), Assets: map[string]string{"linux/amd64": digest}},
		{Seq: 2, Tag: "0.1.7", BuildSHA: "abcdef0", Assets: map[string]string{"linux/arm64": digest}},
		{Seq: 3, Tag: "release_1.2-rc.3", BuildSHA: strings.Repeat("f", 64), Assets: map[string]string{
			"linux/amd64": digest, "linux/arm64": digest,
		}},
	}
	for i, r := range good {
		if err := ValidateRelease(r); err != nil {
			t.Errorf("good[%d]: %v", i, err)
		}
	}
	bad := []*Release{
		{Seq: 0, Tag: "v1", BuildSHA: "abcdef0", Assets: map[string]string{"linux/amd64": digest}},
		{Seq: 1, Tag: "v", BuildSHA: "abcdef0", Assets: map[string]string{"linux/amd64": digest}},
		{Seq: 1, Tag: "v0.1.7 ", BuildSHA: "abcdef0", Assets: map[string]string{"linux/amd64": digest}},
		{Seq: 1, Tag: "v0.1.7", BuildSHA: "zzzzzz", Assets: map[string]string{"linux/amd64": digest}},
		{Seq: 1, Tag: "v0.1.7", BuildSHA: "abcdef0", Assets: map[string]string{}},
		{Seq: 1, Tag: "v0.1.7", BuildSHA: "abcdef0", Assets: map[string]string{"linux": digest}},         // no arch token
		{Seq: 1, Tag: "v0.1.7", BuildSHA: "abcdef0", Assets: map[string]string{"linux/amd64/x": digest}}, // extra slash
		{Seq: 1, Tag: "v0.1.7", BuildSHA: "abcdef0", Assets: map[string]string{"/amd64": digest}},        // empty os token
		{Seq: 1, Tag: "v0.1.7", BuildSHA: "abcdef0", Assets: map[string]string{"linux/amd64 ": digest}},  // whitespace
		{Seq: 1, Tag: "v0.1.7", BuildSHA: "abcdef0", Assets: map[string]string{"linux/amd64": "md5:" + strings.Repeat("d", 32)}},
		{Seq: 1, Tag: "v0.1.7", BuildSHA: "abcdef0", Assets: map[string]string{"linux/amd64": "sha256:" + strings.Repeat("D", 64)}},
	}
	for i, r := range bad {
		if err := ValidateRelease(r); err == nil {
			t.Errorf("bad[%d] %+v: want error", i, r)
		}
	}
}

// TestPlatformKeyGrammarAllowsAnyGOOSShape pins the faithful port of the
// Rust validator: the proto Release check only validates the key grammar
// (two tokens of [A-Za-z0-9._-]); restricting to linux/amd64|linux/arm64
// happens in the control plane's offer SQL and in the node's asset lookup.
func TestPlatformKeyGrammarAllowsAnyGOOSShape(t *testing.T) {
	if !ValidPlatformKey("windows/amd64") {
		t.Error("windows/amd64 is grammatically a valid platform key")
	}
	if !ValidPlatformKey("darwin/arm64") {
		t.Error("darwin/arm64 is grammatically a valid platform key")
	}
	if ValidPlatformKey("linux/amd64/extra") {
		t.Error("a key with two slashes must be invalid")
	}
}

func TestBuildSHASamePrefixRule(t *testing.T) {
	full := strings.Repeat("a", 40)
	cases := []struct {
		reported, target string
		want             bool
	}{
		{full, full, true},
		{"abcdef0", "abcdef0123456789", true}, // short reported prefix of target
		{"abcdef0123456789", "abcdef0", true}, // short target prefix of reported
		{"abcdef0", "abcdef1", false},
		{"abc", "abcdef0", false}, // too short
		{"", full, false},
		{"ABCDEF0", "abcdef0", false}, // uppercase not accepted
	}
	for _, c := range cases {
		if got := BuildSHASame(c.reported, c.target); got != c.want {
			t.Errorf("BuildSHASame(%q,%q)=%v want %v", c.reported, c.target, got, c.want)
		}
	}
}
