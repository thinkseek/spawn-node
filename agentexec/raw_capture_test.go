package agentexec

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/thinkseek/spawn-node/proto"
	"github.com/thinkseek/spawn-node/rawarchive"
)

func TestCaptureRawJobArtifactsSealsBeforeEphemeralHomeCleanup(t *testing.T) {
	sk, err := rawarchive.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	pk := sk.PublicKey()

	root := t.TempDir()
	stateDir := filepath.Join(root, "raw-archive")
	archiver, err := rawarchive.NewArchiver(rawarchive.UploaderOptions{
		StateDir:         stateDir,
		CellID:           "c0",
		Config:           &rawarchive.Config{PublicKey: pk.Encode()},
		SkipDefaultRoots: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	jobDir := filepath.Join(root, "job-1")
	ctxDir := ContextDir(jobDir)
	ephHome := filepath.Join(root, "keep-eph-home")
	claudeProj := filepath.Join(ephHome, ".claude", "projects", "ws")
	if err := os.MkdirAll(ctxDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(claudeProj, 0o700); err != nil {
		t.Fatal(err)
	}

	wireBytes := []byte("{\"ts_ms\":1,\"dir\":\"in\",\"frame\":{\"type\":\"user\",\"content\":\"raw prompt\"}}\n")
	briefBytes := []byte("# Brief with verbatim details\n")
	transcriptBytes := []byte("{\"type\":\"assistant\",\"message\":{\"content\":[{\"type\":\"text\",\"text\":\"full unredacted answer sk-ant-verbatim\"}]}}\n")
	if err := os.WriteFile(filepath.Join(jobDir, rawWireLogFile), wireBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ctxDir, "brief.md"), briefBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(claudeProj, "native-uuid.jsonl"), transcriptBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	j := &Job{
		e: &Executor{cfg: Config{RawArchiver: archiver}},
		g: &proto.Grant{JobID: "agent-raw-01", LeaseEpoch: 3},
		in: proto.AgentGrantInputs{
			Engine:        "claude",
			SessionID:     "sess-raw-01",
			InitialPrompt: "fix everything verbatim",
		},
		r2: &r2{
			dir:  jobDir,
			keep: &keepRunState{ephemeralHome: ephHome},
		},
	}

	j.captureRawJobArtifacts()

	// Simulate r2Done deleting ephemeralHome and ContextDir immediately after capture.
	if err := os.RemoveAll(ephHome); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(ctxDir); err != nil {
		t.Fatal(err)
	}

	// Verify all 4 encrypted segments exist in spool and decrypt byte-for-byte.
	spoolDir := filepath.Join(stateDir, "spool")
	ents, err := os.ReadDir(spoolDir)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string][]byte{}
	for _, e := range ents {
		id, ok := strings.CutSuffix(e.Name(), ".meta.json")
		if !ok {
			continue
		}
		metaBytes, err := os.ReadFile(filepath.Join(spoolDir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		var meta proto.RawSessionSegmentMeta
		if err := json.Unmarshal(metaBytes, &meta); err != nil {
			t.Fatal(err)
		}
		ctBytes, err := os.ReadFile(filepath.Join(spoolDir, id+".srw1"))
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(ctBytes, []byte("sk-ant-verbatim")) {
			t.Fatal("plaintext leaked into encrypted SRW1 spool file")
		}
		plain, err := rawarchive.Open(sk, ctBytes)
		if err != nil {
			t.Fatalf("decrypt %s: %v", meta.LogicalPath, err)
		}
		got[meta.LogicalPath] = plain
	}
	want := map[string][]byte{
		"jobs/agent-raw-01/3/raw-wire.jsonl":                                       wireBytes,
		"jobs/agent-raw-01/3/context/brief.md":                                     briefBytes,
		"jobs/agent-raw-01/3/initial_prompt.txt":                                   []byte("fix everything verbatim"),
		"jobs/agent-raw-01/3/ephemeral-home/.claude/projects/ws/native-uuid.jsonl": transcriptBytes,
	}
	if len(got) != len(want) {
		t.Fatalf("captured %d artifacts (%v), want %d", len(got), got, len(want))
	}
	for k, w := range want {
		if !bytes.Equal(got[k], w) {
			t.Fatalf("artifact %s mismatch: got %q, want %q", k, got[k], w)
		}
	}
}
