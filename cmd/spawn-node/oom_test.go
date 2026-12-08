package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/thinkseek/spawn-node/sandbox"
)

func withOOMProbe(t *testing.T, goos string, scores map[string]unitScore, err error) {
	t.Helper()
	oldOS, oldProbe := oomGOOS, probeUnitScore
	t.Cleanup(func() { oomGOOS, probeUnitScore = oldOS, oldProbe })
	oomGOOS = goos
	probeUnitScore = func(_ context.Context, unit string) (unitScore, error) {
		if err != nil {
			return unitScore{}, err
		}
		return scores[unit], nil
	}
}

func TestEvaluateOomProtection(t *testing.T) {
	floor := sandbox.GateOOMScoreAdj
	for _, tc := range []struct {
		name   string
		goos   string
		scores map[string]unitScore
		err    error
		want   OomProtectionStatus
		daemon *int
		hc     *int
		reason string
		dropIn bool
	}{
		{name: "darwin", goos: "darwin", want: OomUnsupportedPlatform, reason: "Linux-only"},
		{name: "no systemctl", goos: "linux", err: errors.New("systemctl --user show spawn-node.service: exec: not found"),
			want: OomExposed, reason: "not found", dropIn: true},
		{name: "not running", goos: "linux", scores: map[string]unitScore{}, want: OomExposed, reason: "not running", dropIn: true},
		{name: "gradient, no hc", goos: "linux", scores: map[string]unitScore{nodeUnit: {Running: true}},
			want: OomProtected, daemon: ptr(0)},
		{name: "negative ignored by user manager", goos: "linux",
			scores: map[string]unitScore{nodeUnit: {Running: true, Asked: -500}, hcUnit: {Running: true, Effective: 100}},
			want:   OomProtected, daemon: ptr(0), hc: ptr(100), reason: "asks OOMScoreAdjust=-500 but runs at 0"},
		{name: "daemon at the floor", goos: "linux", scores: map[string]unitScore{nodeUnit: {Running: true, Effective: floor, Asked: floor}},
			want: OomExposed, daemon: ptr(floor), reason: "not below the gate floor", dropIn: true},
		{name: "hc above the floor", goos: "linux",
			scores: map[string]unitScore{nodeUnit: {Running: true, Effective: -500, Asked: -500}, hcUnit: {Running: true, Effective: 900}},
			want:   OomExposed, daemon: ptr(-500), hc: ptr(900), reason: "spawn-hc.service oom_score_adj 900", dropIn: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			withOOMProbe(t, tc.goos, tc.scores, tc.err)
			v := evaluateOomProtection(context.Background())
			if v.Status != tc.want || !eqIntPtr(v.DaemonScore, tc.daemon) || !eqIntPtr(v.HCScore, tc.hc) ||
				!strings.Contains(v.Reason, tc.reason) || (v.SuggestedDropIn != "") != tc.dropIn {
				t.Fatalf("got %+v (reason %q)", v, v.Reason)
			}
			if tc.daemon != nil && *v.ChildFloorScore != max(floor, *tc.daemon) {
				t.Fatalf("child floor %d", *v.ChildFloorScore)
			}
		})
	}
}

func ptr(i int) *int { return &i }

func eqIntPtr(a, b *int) bool { return (a == nil) == (b == nil) && (a == nil || *a == *b) }

func TestDoctorReportsOomProtection(t *testing.T) {
	withOOMProbe(t, "darwin", nil, nil)
	var out, errb bytes.Buffer
	if code := run([]string{"doctor", "--root", t.TempDir(), "--json"}, nil, &out, &errb); code != exitOK {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	var rep struct {
		OomProtection *OomProtectionVerdict `json:"oom_protection"`
	}
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatal(err)
	}
	if rep.OomProtection == nil || rep.OomProtection.Status != OomUnsupportedPlatform {
		t.Fatalf("oom_protection %+v", rep.OomProtection)
	}
	out.Reset()
	run([]string{"status", "--root", t.TempDir(), "--json"}, nil, &out, &errb)
	if strings.Contains(out.String(), "oom_protection") {
		t.Fatal("status must not probe the OOM order")
	}
}

func runProtect(t *testing.T, stdin string, args ...string) (int, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := run(append([]string{"protect"}, args...), strings.NewReader(stdin), &out, &errb)
	return code, out.String() + errb.String()
}

func dropInPaths(dir string) []string {
	return []string{
		filepath.Join(dir, nodeUnit+".d", oomDropInName),
		filepath.Join(dir, hcUnit+".d", oomDropInName),
	}
}

func TestProtectDryRunApplyUndoIdempotent(t *testing.T) {
	withOOMProbe(t, "linux", nil, nil)
	dir := filepath.Join(t.TempDir(), "user")
	paths := dropInPaths(dir)

	code, out := runProtect(t, "", "--dry-run", "--unit-dir", dir)
	if code != exitOK || !strings.Contains(out, "OOMScoreAdjust=-500") || !strings.Contains(out, "dry run") {
		t.Fatalf("dry run: %d %s", code, out)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatal("dry run touched disk")
	}

	if code, out = runProtect(t, "n\n", "--unit-dir", dir); code != exitFailure || !strings.Contains(out, "aborted") {
		t.Fatalf("declined: %d %s", code, out)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatal("declined prompt touched disk")
	}

	if code, out = runProtect(t, "y\n", "--unit-dir", dir); code != exitOK {
		t.Fatalf("apply: %d %s", code, out)
	}
	for _, p := range paths {
		if b, err := os.ReadFile(p); err != nil || string(b) != oomDropIn() {
			t.Fatalf("%s: %q %v", p, b, err)
		}
	}
	if code, out = runProtect(t, "", "--yes", "--unit-dir", dir); code != exitOK || !strings.Contains(out, "nothing to do") {
		t.Fatalf("re-apply: %d %s", code, out)
	}

	// A stale drop-in of ours is rewritten.
	os.WriteFile(paths[0], []byte(oomDropInMarker+"\n[Service]\nOOMScoreAdjust=-100\n"), 0o644)
	if code, out = runProtect(t, "", "--yes", "--unit-dir", dir); code != exitOK || strings.Contains(out, paths[1]) {
		t.Fatalf("refresh: %d %s", code, out)
	}
	if b, _ := os.ReadFile(paths[0]); string(b) != oomDropIn() {
		t.Fatalf("stale drop-in kept: %q", b)
	}

	// Undo removes the files and the directories they leave empty; a
	// second undo has nothing to do.
	if code, out = runProtect(t, "", "--undo", "--dry-run", "--unit-dir", dir); code != exitOK || !strings.Contains(out, "remove ") {
		t.Fatalf("undo dry run: %d %s", code, out)
	}
	if _, err := os.Stat(paths[0]); err != nil {
		t.Fatal("undo dry run removed a file")
	}
	os.WriteFile(filepath.Join(dir, hcUnit+".d", "10-other.conf"), []byte("[Service]\n"), 0o644)
	if code, out = runProtect(t, "", "--undo", "--yes", "--unit-dir", dir); code != exitOK {
		t.Fatalf("undo: %d %s", code, out)
	}
	if _, err := os.Stat(filepath.Dir(paths[0])); !os.IsNotExist(err) {
		t.Fatal("empty drop-in directory kept")
	}
	if _, err := os.Stat(filepath.Join(dir, hcUnit+".d", "10-other.conf")); err != nil {
		t.Fatal("undo removed a foreign drop-in")
	}
	if code, out = runProtect(t, "", "--undo", "--yes", "--unit-dir", dir); code != exitOK || !strings.Contains(out, "nothing to do") {
		t.Fatalf("second undo: %d %s", code, out)
	}
}

func TestProtectRefusesForeignDropIn(t *testing.T) {
	withOOMProbe(t, "linux", nil, nil)
	dir := t.TempDir()
	p := dropInPaths(dir)[0]
	os.MkdirAll(filepath.Dir(p), 0o755)
	os.WriteFile(p, []byte("[Service]\nOOMScoreAdjust=-900\n"), 0o644)
	for _, args := range [][]string{{"--yes"}, {"--undo", "--yes"}} {
		if code, out := runProtect(t, "", append(args, "--unit-dir", dir)...); code != exitFailure || !strings.Contains(out, "not written by spawn-node protect") {
			t.Fatalf("%v: %d %s", args, code, out)
		}
	}
	if b, _ := os.ReadFile(p); string(b) != "[Service]\nOOMScoreAdjust=-900\n" {
		t.Fatal("foreign drop-in changed")
	}
}

func TestProtectUnsupportedPlatformAndUsage(t *testing.T) {
	withOOMProbe(t, "darwin", nil, nil)
	if code, out := runProtect(t, "", "--dry-run", "--unit-dir", t.TempDir()); code != exitFailure || !strings.Contains(out, string(OomUnsupportedPlatform)) {
		t.Fatalf("darwin: %d %s", code, out)
	}
	if code, _ := runProtect(t, "", "extra"); code != exitUsage {
		t.Fatalf("positional: %d", code)
	}
}
