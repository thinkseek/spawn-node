package proto_test

import (
	"bytes"
	"encoding/json"
	"os"
	"testing"

	"github.com/thinkseek/spawn-node/proto"
)

// The AR-5C byte contract across the two repositories (blueprint §2.9):
// spawn-cli remote_agent.rs pins AGENT_GRANT_V2, GO_RESULT_META_AGENT and
// GO_BEAT_TIERS with the same bytes as testdata/ar5c/.

// AGENT_GRANT_V2: an unattended runtime-2 agent grant parses, its inputs
// carry workspace{repo, base}, and it re-encodes byte for byte.
func TestAgentGrantV2(t *testing.T) {
	raw, err := os.ReadFile("../testdata/ar5c/agent_grant_v2.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := proto.ValidateJSON(raw); err != nil {
		t.Fatal(err)
	}
	var g proto.Grant
	if err := json.Unmarshal(raw, &g); err != nil {
		t.Fatal(err)
	}
	in, err := proto.ParseAgentGrantInputs(g.Inputs)
	if err != nil {
		t.Fatal(err)
	}
	if g.Kind != proto.JobKindAgent || in.Workspace == nil || in.Workspace.Repo != "spawn" ||
		in.Workspace.Base != "5f0c2a9b7e1d3c4a6b8d0e2f4a6c8e0b1d3f5a7c" || in.PromptMode != "oneshot" ||
		g.Cost["tmpfs_mb"] != 32768 || g.Cost["agent_claude"] != 1 {
		t.Fatalf("grant %+v inputs %+v", g, in)
	}
	if err := proto.CheckGrantEnvForKind(g.Kind, g.Env); err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(g); err != nil {
		t.Fatal(err)
	}
	if got := bytes.TrimSuffix(b.Bytes(), []byte("\n")); !bytes.Equal(got, raw) {
		t.Fatalf("re-encoded grant differs:\n%s\n%s", got, raw)
	}
	in2, _ := json.Marshal(in)
	if string(in2) != string(g.Inputs) {
		t.Fatalf("inputs re-encode differently:\n%s\n%s", in2, g.Inputs)
	}
	// D3: the dead Stage-1 fields are gone; workspace excludes working_dir.
	for _, bad := range []string{
		`{"engine":"claude","workspace":{"repo":"spawn","base":"5f0c2a9b7e1d3c4a6b8d0e2f4a6c8e0b1d3f5a7c"},"working_dir":"x"}`,
		`{"engine":"claude","workspace":{"repo":"../x","base":"5f0c2a9b7e1d3c4a6b8d0e2f4a6c8e0b1d3f5a7c"}}`,
		`{"engine":"claude","workspace":{"repo":"spawn","base":"HEAD"}}`,
		`{"engine":"claude","workspace":{"repo":"a..b","base":"5f0c2a9b7e1d3c4a6b8d0e2f4a6c8e0b1d3f5a7c"}}`,
		`{"engine":"claude","workspace":{"repo":".Spawn","base":"5f0c2a9b7e1d3c4a6b8d0e2f4a6c8e0b1d3f5a7c"}}`,
		`{"engine":"claude","workspace":{"repo":"sp/awn","base":"5f0c2a9b7e1d3c4a6b8d0e2f4a6c8e0b1d3f5a7c"}}`,
	} {
		if _, err := proto.ParseAgentGrantInputs(json.RawMessage(bad)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	// M5: a repo name may carry capitals (the mirror's own names do).
	for _, repo := range []string{"Spawn", "spawn-node", "Spawn_Android.v2"} {
		ok := `{"engine":"claude","workspace":{"repo":"` + repo + `","base":"5f0c2a9b7e1d3c4a6b8d0e2f4a6c8e0b1d3f5a7c"}}`
		if _, err := proto.ParseAgentGrantInputs(json.RawMessage(ok)); err != nil {
			t.Errorf("refused %s: %v", repo, err)
		}
	}
}

// The integrator's gate flags pass a gate grant's env with their values
// checked (§4.4).
func TestGateFlags(t *testing.T) {
	ok := map[string]string{"SPAWN_GATE_BASE_CHECK": "check-web-e2e.sh", "SPAWN_GATE_RED_UNSOLVED": "1", "SPAWN_GATE_OWNER_CANDIDATE": "1"}
	if err := proto.CheckGrantEnv(ok); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []map[string]string{
		{"SPAWN_GATE_BASE_CHECK": "../check-x.sh"},
		{"SPAWN_GATE_BASE_CHECK": "check-x.sh/y"},
		{"SPAWN_GATE_BASE_CHECK": "web-e2e.sh"},
		{"SPAWN_GATE_BASE_CHECK": "check-..sh"},
		{"SPAWN_GATE_BASE_CHECK": ""},
		{"SPAWN_GATE_RED_UNSOLVED": "0"},
		{"SPAWN_GATE_OWNER_CANDIDATE": "true"},
	} {
		if err := proto.CheckGrantEnv(bad); err == nil {
			t.Errorf("accepted %v", bad)
		}
	}
	// Never on an agent grant.
	if err := proto.CheckGrantEnvForKind(proto.JobKindAgent, map[string]string{"SPAWN_GATE_RED_UNSOLVED": "1"}); err == nil {
		t.Error("an agent grant carried a gate flag")
	}
}

// GoBeatTiers is GO_BEAT_TIERS: an N252 beat with both tiers, memory and
// disks, as the node sends it.
const GoBeatTiers = `{"v":1,"cell_id":"c0","state":"active","spec_sha256":"0000000000000000000000000000000000000000000000000000000000000000","capacities":{"gate_sandbox":{"free":11,"total":12},"agent_claude":{"free":7,"total":8}},"tmpfs_budget_mb":{"free":983040,"total":1048576},"scratch_budget_mb":{"free":2097152,"total":4194304},"leases":[{"job_id":"agent-0123456789abcdef","lease_epoch":1,"phase":"running","elapsed_s":12}],"lease_results_pending":[],"warm_bases":["5f0c2a9b7e1d3c4a6b8d0e2f4a6c8e0b1d3f5a7c"],"load1_milli":5120,"edge":"timer","mem_total_bytes":2199023255552,"mem_avail_bytes":2188285837312,"ephemeral_ram_budget_bytes":1638530023424,"disks":[{"mount_point":"/","fs_type":"ext4","role":"root","total_bytes":106300440576,"avail_bytes":64424509440,"used_pct":40},{"mount_point":"/data01","fs_type":"xfs","role":"data","total_bytes":3840774504448,"avail_bytes":3329673396224,"used_pct":12}]}`

func TestGoBeatTiers(t *testing.T) {
	el := int64(12)
	load := int64(5120)
	hb := proto.Heartbeat{
		V: 1, CellID: "c0", State: "active", SpecSHA256: "0000000000000000000000000000000000000000000000000000000000000000",
		Capacities:      proto.Pools{{Name: "gate_sandbox", Free: 11, Total: 12}, {Name: "agent_claude", Free: 7, Total: 8}},
		TmpfsBudgetMB:   proto.FreeTotal{Free: 983040, Total: 1048576},
		ScratchBudgetMB: &proto.FreeTotal{Free: 2097152, Total: 4194304},
		Leases:          []proto.BeatLease{{JobID: "agent-0123456789abcdef", LeaseEpoch: 1, Phase: proto.PhaseRunning, ElapsedS: &el}},
		WarmBases:       []string{"5f0c2a9b7e1d3c4a6b8d0e2f4a6c8e0b1d3f5a7c"},
		Load1Milli:      &load, Edge: proto.EdgeTimer,
		Memory: &proto.Memory{MemTotalBytes: 2 << 40, MemAvailBytes: 2<<40 - 10<<30, EphemeralRAMBudgetBytes: 2<<40 - 10<<30 - 512<<30},
		Disks: []proto.Disk{
			{MountPoint: "/", FSType: "ext4", Role: proto.DiskRoot, TotalBytes: 99 << 30, AvailBytes: 60 << 30, UsedPct: 40},
			{MountPoint: "/data01", FSType: "xfs", Role: proto.DiskData, TotalBytes: 3577 << 30, AvailBytes: 3101 << 30, UsedPct: 12},
		},
	}
	got, err := hb.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != GoBeatTiers {
		t.Fatalf("GO_BEAT_TIERS:\n%s\nwant\n%s", got, GoBeatTiers)
	}
	if file, err := os.ReadFile("../testdata/ar5c/go_beat_tiers.json"); err != nil || string(file) != GoBeatTiers {
		t.Fatalf("testdata/ar5c/go_beat_tiers.json differs from GoBeatTiers: %v", err)
	}
	parsed, err := proto.ParseHeartbeat([]byte(GoBeatTiers))
	if err != nil {
		t.Fatal(err)
	}
	if parsed.ScratchBudgetMB == nil || *parsed.ScratchBudgetMB != *hb.ScratchBudgetMB || bytes.Contains(got, []byte("mem_available_mb")) {
		t.Fatalf("parsed %+v", parsed)
	}
}
