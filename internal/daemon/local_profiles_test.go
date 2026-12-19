package daemon

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/thinkseek/spawn-node/proto"
)

func TestDiscoverLocalAgyHomesFindsT3AndSpawnProfilesWithoutReadingSecrets(t *testing.T) {
	root := t.TempDir()
	t3Signed := filepath.Join(root, ".t3", "userdata", "providers", "antigravity", "ac0a3dfd6dddb209", "usage-home")
	t3Unsigned := filepath.Join(root, ".t3", "userdata", "providers", "antigravity", "61eb22142a9ded8a", "usage-home")
	manualSub := filepath.Join(root, ".spawn-node", "agy-homes", "ultra-sub1")
	for _, d := range []string{t3Signed, t3Unsigned, manualSub} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}

	probe := func(_ context.Context, home string) bool {
		return home == t3Signed || home == manualSub
	}
	got := DiscoverLocalAgyHomes(context.Background(), root, probe)
	if _, hasRawHome := got["agy:default"]; hasRawHome {
		t.Fatalf("raw userHome must not be exposed as jailed engine home")
	}
	if got["agy:t3-ac0a3dfd"] != t3Signed {
		t.Fatalf("expected agy:t3-ac0a3dfd=%s, got %q", t3Signed, got["agy:t3-ac0a3dfd"])
	}
	if got["agy:ultra-sub1"] != manualSub {
		t.Fatalf("expected agy:ultra-sub1=%s, got %q", manualSub, got["agy:ultra-sub1"])
	}
	if _, exists := got["agy:t3-61eb2214"]; exists {
		t.Fatalf("unsigned T3 profile should not be included")
	}
	if _, hasDupDefault := got["agy"]; hasDupDefault {
		t.Fatalf("discovered profiles must not duplicate a path into default agy key")
	}
	if err := engineHomeConflict(got, nil, nil, nil); err != nil {
		t.Fatalf("discovered profiles must pass engineHomeConflict without overlap: %v", err)
	}

	// Explicit config entries override discovered paths and suppress path overlaps.
	explicit := map[string]string{
		"agy:ultra-sub1": "/custom/override",
		"agy":            t3Signed,
	}
	merged := MergeDiscoveredHomes(explicit, got)
	if merged["agy:ultra-sub1"] != "/custom/override" {
		t.Fatalf("explicit entry must win, got %q", merged["agy:ultra-sub1"])
	}
	if _, overlapped := merged["agy:t3-ac0a3dfd"]; overlapped {
		t.Fatalf("discovered entry overlapping explicit path must be skipped")
	}
	if err := engineHomeConflict(merged, nil, nil, nil); err != nil {
		t.Fatalf("merged profiles must pass engineHomeConflict without overlap: %v", err)
	}

	labels := ProfileLabels(got)
	want := []string{"agy-profile:t3-ac0a3dfd", "agy-profile:ultra-sub1"}
	if !slices.Equal(labels, want) {
		t.Fatalf("ProfileLabels = %v, want %v", labels, want)
	}
	if !hasEngineHome(got, "agy") {
		t.Fatalf("expected hasEngineHome(agy)=true")
	}
	if hasEngineHome(got, "codex") {
		t.Fatalf("expected hasEngineHome(codex)=false")
	}
}

func TestParseAgentGrantInputsExecutionProfileValidation(t *testing.T) {
	okRaw := []byte(`{"engine":"agy","execution_profile":"t3-ac0a3dfd"}`)
	in, err := proto.ParseAgentGrantInputs(okRaw)
	if err != nil {
		t.Fatalf("valid execution_profile failed: %v", err)
	}
	if in.ExecutionProfile != "t3-ac0a3dfd" {
		t.Fatalf("got execution_profile=%q", in.ExecutionProfile)
	}

	badRaw := []byte(`{"engine":"agy","execution_profile":"../escape"}`)
	if _, err := proto.ParseAgentGrantInputs(badRaw); err == nil {
		t.Fatalf("invalid execution_profile must be rejected")
	}
}
