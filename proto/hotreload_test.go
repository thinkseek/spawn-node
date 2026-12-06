package proto

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestHotReloadWireShape(t *testing.T) {
	st := &HotReloadState{
		Phase:       HotReloadPhaseAdopted,
		Adopted:     2,
		HandoverSeq: 3,
		Sessions: []HotReloadSessionRef{{
			JobID: "job-aaaaaaaa", LeaseEpoch: 1, HerdrAddr: "pane-1",
			Cgroup: "hc", NativeSessionID: "sess-1",
		}},
	}
	raw, err := json.Marshal(st)
	if err != nil {
		t.Fatal(err)
	}
	want := `"phase":"adopted","adopted":2,"handover_seq":3`
	if !strings.Contains(string(raw), want) {
		t.Fatalf("hot_reload JSON = %s, want substring %s", raw, want)
	}
	var back HotReloadState
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatal(err)
	}
	if back.Phase != HotReloadPhaseAdopted || back.Adopted != 2 || len(back.Sessions) != 1 {
		t.Fatalf("round trip = %+v", back)
	}

	// A steady heartbeat without the block omits the key.
	hb := Heartbeat{V: 1, CellID: "c0"}
	body, err := hb.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(body), "hot_reload") {
		t.Fatalf("steady beat must omit hot_reload: %s", body)
	}
}

func TestValidateHotReloadGrammar(t *testing.T) {
	good := []*HotReloadState{
		nil,
		{},
		{Phase: HotReloadPhaseHandingOver, HandoverSeq: 1},
		{Phase: HotReloadPhaseAdopted, Adopted: MaxHotReloadSessions,
			Sessions: []HotReloadSessionRef{{JobID: "job-aaaaaaaa", LeaseEpoch: 1, Cgroup: "node"}}},
	}
	for i, h := range good {
		if err := ValidateHotReload(h); err != nil {
			t.Errorf("good[%d] %+v: %v", i, h, err)
		}
	}
	bad := []*HotReloadState{
		{Phase: "done"},
		{Adopted: -1},
		{HandoverSeq: -1},
		{Sessions: []HotReloadSessionRef{{JobID: "bad", LeaseEpoch: 1}}},
		{Sessions: []HotReloadSessionRef{{JobID: "job-aaaaaaaa", LeaseEpoch: 0}}},
		{Sessions: []HotReloadSessionRef{{JobID: "job-aaaaaaaa", LeaseEpoch: 1, Cgroup: "weird"}}},
	}
	for i, h := range bad {
		if err := ValidateHotReload(h); err == nil {
			t.Errorf("bad[%d] %+v: want error", i, h)
		}
	}
	tooMany := &HotReloadState{}
	for i := 0; i < MaxHotReloadSessions+1; i++ {
		tooMany.Sessions = append(tooMany.Sessions, HotReloadSessionRef{JobID: "job-aaaaaaaa", LeaseEpoch: uint64(i + 1)})
	}
	if err := ValidateHotReload(tooMany); err == nil {
		t.Fatal("expected error for too many session refs")
	}
}

func TestSnapshotDigestValidationAndInputs(t *testing.T) {
	d := "sha256:" + strings.Repeat("a", 64)
	if !ValidSnapshotDigest(d) {
		t.Fatal("valid snapshot digest rejected")
	}
	for _, bad := range []string{"", "sha256:ABC", "sha256:" + strings.Repeat("A", 64), "md5:" + strings.Repeat("a", 32),
		"sha256:" + strings.Repeat("a", 63), "sha256:" + strings.Repeat("a", 65)} {
		if ValidSnapshotDigest(bad) {
			t.Errorf("invalid snapshot digest %q accepted", bad)
		}
	}
	// A grant inputs payload carrying snapshot_digest parses and validates.
	raw := []byte(`{"engine":"claude","prompt_mode":"resume","resume_native_session_id":"sess-x",` +
		`"snapshot_digest":"` + d + `"}`)
	in, err := ParseAgentGrantInputs(raw)
	if err != nil {
		t.Fatalf("parse inputs with snapshot: %v", err)
	}
	if in.SnapshotDigest != d || in.PromptMode != "resume" || in.ResumeNativeSessionID != "sess-x" {
		t.Fatalf("parsed inputs = %+v", in)
	}
	badRaw := []byte(`{"engine":"claude","snapshot_digest":"nope"}`)
	if _, err := ParseAgentGrantInputs(badRaw); err == nil {
		t.Fatal("invalid snapshot_digest must fail input validation")
	}
}
