package agentexec

import (
	"fmt"
	"io/fs"
	"path/filepath"
	"strings"
	"time"

	"github.com/thinkseek/spawn-node/rawarchive"
)

const rawWireLogFile = "raw-wire.jsonl"

// captureRawJobArtifacts seals and enqueues every verbatim session artifact of
// this runtime-2 job (raw wire JSONL, initial prompt/brief, ephemeral Keep home
// transcripts for Claude/Codex/Agy/Gemini, and any bound native transcript)
// synchronously into the node's encrypted SRW1 spool BEFORE r2Done removes
// ephemeralHome or ContextDir.
func (j *Job) captureRawJobArtifacts() {
	archiver := j.e.cfg.RawArchiver
	st := j.r2
	if archiver == nil || st == nil || !archiver.Enabled() {
		return
	}
	nowMs := uint64(time.Now().UnixMilli())
	jobPrefix := fmt.Sprintf("jobs/%s/%d", j.g.JobID, j.g.LeaseEpoch)
	nativeID := j.nativeSessionID()

	enqueue := func(artifactKind, relPath, filePath string) {
		in := rawarchive.SegmentInput{
			SourceKind:      "spawn_remote_job",
			Engine:          j.in.Engine,
			ArtifactKind:    artifactKind,
			SessionKey:      fmt.Sprintf("job:%s:%d:%s", j.g.JobID, j.g.LeaseEpoch, relPath),
			LogicalPath:     jobPrefix + "/" + relPath,
			JobID:           j.g.JobID,
			LeaseEpoch:      j.g.LeaseEpoch,
			SpawnSessionID:  j.in.SessionID,
			NativeSessionID: nativeID,
			Generation:      0,
			CapturedAtMs:    nowMs,
		}
		if err := archiver.EnqueueFile(in, filePath); err != nil {
			j.logf("rawarchive capture %s: %v", relPath, err)
		}
	}

	// 1. Verbatim structured wire JSONL (every user/steer prompt, model reply, thinking, tool call/result, MCP).
	if st.dir != "" {
		enqueue("wire_log", rawWireLogFile, filepath.Join(st.dir, rawWireLogFile))
		enqueue("prompt_brief", "context/brief.md", filepath.Join(ContextDir(st.dir), "brief.md"))
	}

	// 2. Verbatim initial prompt (inline grant input).
	if strings.TrimSpace(j.in.InitialPrompt) != "" {
		in := rawarchive.SegmentInput{
			SourceKind:      "spawn_remote_job",
			Engine:          j.in.Engine,
			ArtifactKind:    "prompt_brief",
			SessionKey:      fmt.Sprintf("job:%s:%d:initial_prompt.txt", j.g.JobID, j.g.LeaseEpoch),
			LogicalPath:     jobPrefix + "/initial_prompt.txt",
			JobID:           j.g.JobID,
			LeaseEpoch:      j.g.LeaseEpoch,
			SpawnSessionID:  j.in.SessionID,
			NativeSessionID: nativeID,
			Generation:      0,
			CapturedAtMs:    nowMs,
		}
		if err := archiver.EnqueuePlaintext(in, []byte(j.in.InitialPrompt)); err != nil {
			j.logf("rawarchive capture initial_prompt: %v", err)
		}
	}

	// 3. Every native transcript written inside Keep's ephemeralHome BEFORE deletion!
	if st.keep != nil && st.keep.ephemeralHome != "" {
		j.captureEphemeralHomeTranscripts(st.keep.ephemeralHome, enqueue)
	}
}

func (j *Job) captureEphemeralHomeTranscripts(homeDir string, enqueue func(artifactKind, relPath, filePath string)) {
	_ = filepath.WalkDir(homeDir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.Type()&fs.ModeSymlink != 0 {
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			return nil
		}
		rel, rerr := filepath.Rel(homeDir, p)
		if rerr != nil {
			return nil
		}
		relSlash := filepath.ToSlash(rel)
		low := strings.ToLower(d.Name())
		isTranscript := strings.HasSuffix(low, ".jsonl") ||
			(strings.Contains(relSlash, "chats/") && strings.HasPrefix(low, "session-") && strings.HasSuffix(low, ".json"))
		if !isTranscript {
			return nil
		}
		kind := "native_transcript"
		if strings.Contains(relSlash, "/subagents/") || low == "transcript.jsonl" {
			kind = "session_sidecar"
		}
		enqueue(kind, "ephemeral-home/"+relSlash, p)
		return nil
	})
}
