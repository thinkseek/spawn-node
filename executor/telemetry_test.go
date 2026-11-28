package executor

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/thinkseek/spawn-node/internal/testrepo"
	"github.com/thinkseek/spawn-node/proto"
	"github.com/thinkseek/spawn-node/result"
)

func TestExecutorWorkTimeAndCASHitTelemetry(t *testing.T) {
	h := newHarness(t)
	stub := `#!/bin/sh
printf '{"v":1,"verdict":"accepted"}\n' > "$SPAWN_GATE_VERDICT"
exit 0
`
	ctl := h.controller(fakeGate{}, map[string]testrepo.File{"scripts/rsi/gate.sh": {Body: stub, Exec: true}})

	// 1. Cold run: fetches inputs over gateway (CAS misses > 0, CAS hits == 0).
	// Default IncludeTelemetryInMeta=false preserves meta.json golden compatibility
	// while still writing telemetry.json beside meta.json.
	g1 := h.grant(1, ctl, 60, nil)
	j1, err := h.exec.Start(g1, h.dir(g1))
	if err != nil {
		t.Fatal(err)
	}
	h.wait(j1.(*Job))

	meta1, _ := h.read(g1)
	if strings.Contains(meta1, `"telemetry"`) {
		t.Fatalf("unexpected telemetry inside meta.json when IncludeTelemetryInMeta=false: %s", meta1)
	}
	tel1, err := result.ReadTelemetry(h.dir(g1))
	if err != nil {
		t.Fatalf("ReadTelemetry cold: %v", err)
	}
	if tel1.WallMs < 0 || tel1.CASMisses == 0 || tel1.CASHits != 0 || tel1.BytesFetched <= 0 || tel1.BytesDeduped != 0 {
		t.Fatalf("cold telemetry mismatch: %+v", tel1)
	}

	// 2. Warm run with identical inputs hits CAS with zero bytes fetched.
	g2 := h.grant(2, ctl, 60, nil)
	j2, err := h.exec.Start(g2, h.dir(g2))
	if err != nil {
		t.Fatal(err)
	}
	h.wait(j2.(*Job))

	tel2, err := result.ReadTelemetry(h.dir(g2))
	if err != nil {
		t.Fatalf("ReadTelemetry warm: %v", err)
	}
	if tel2.CASHits != tel1.CASMisses || tel2.CASMisses != 0 || tel2.BytesDeduped != tel1.BytesFetched || tel2.BytesFetched != 0 {
		t.Fatalf("warm telemetry mismatch: got %+v (cold was %+v)", tel2, tel1)
	}

	// 3. Executor snapshot aggregates completed jobs and CAS accounting.
	execTel := h.exec.TelemetrySnapshot()
	if execTel.JobsCompleted != 2 || execTel.CASHits != tel2.CASHits || execTel.CASMisses != tel1.CASMisses ||
		execTel.BytesFetched != tel1.BytesFetched || execTel.BytesDeduped != tel1.BytesFetched {
		t.Fatalf("Executor.TelemetrySnapshot = %+v (cold=%+v warm=%+v)", execTel, tel1, tel2)
	}

	// 4. Enabling IncludeTelemetryInMeta embeds result.Telemetry cleanly into meta.json.
	h.exec.cfg.IncludeTelemetryInMeta = true
	g3 := h.grant(3, ctl, 60, nil)
	j3, err := h.exec.Start(g3, h.dir(g3))
	if err != nil {
		t.Fatal(err)
	}
	h.wait(j3.(*Job))

	meta3, _ := h.read(g3)
	if err := proto.ValidateJSON([]byte(meta3)); err != nil {
		t.Fatalf("meta.json with telemetry failed ValidateJSON: %v", err)
	}
	var parsed result.Meta
	if err := json.Unmarshal([]byte(meta3), &parsed); err != nil {
		t.Fatal(err)
	}
	if parsed.Telemetry == nil || parsed.Telemetry.CASHits != tel1.CASMisses || parsed.Telemetry.BytesDeduped != tel1.BytesFetched {
		t.Fatalf("meta.Telemetry = %+v", parsed.Telemetry)
	}
}
