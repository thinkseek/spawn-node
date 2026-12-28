package agentexec

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/internal/hostdisk"
	"github.com/thinkseek/spawn-node/proto"
	"github.com/thinkseek/spawn-node/result"
	"github.com/thinkseek/spawn-node/tiers"
)

// An engine refused for quota (agy's RESOURCE_EXHAUSTED with its reset
// hint) or broken auth (a signed-out CLI) is classified as such, the hint
// clamped to a day; nothing else changes the outcome.
func TestKeepQuotaAndAuthClassification(t *testing.T) {
	for _, tc := range []struct {
		log, want string
		retry     int64
	}{
		{"Error: RESOURCE_EXHAUSTED: Individual quota reached. Resets in 31h35m16s", "quota_exhausted", 86400},
		{"RESOURCE_EXHAUSTED: quota_exhausted. Resets in 2m30s", "quota_exhausted", 150},
		{`{"error_code": 429}`, "rate_limited", 0},
		{`{"error_code":429,"retry_after":7,"status":"RESOURCE_EXHAUSTED"}`, "rate_limited", 7},
		{`{"error_code":429,"code":"insufficient_quota"}`, "quota_exhausted", 3600},
		{"status: UNAUTHENTICATED (code 16)", "auth_broken", 0},
		{"token exchange: invalid_grant", "auth_broken", 0},
		{"Please sign in to continue", "auth_broken", 0},
		{"all good", "", 0},
	} {
		j, code := &Job{r2: &r2{keep: &keepRunState{}}, e: &Executor{cfg: Config{}}}, 1
		j.noteKeepOutcome(&code, false, tc.log)
		if j.r2.keep.out != tc.want || j.r2.keep.retryAfter != tc.retry {
			t.Errorf("%q: outcome %q retry %d, want %q %d", tc.log, j.r2.keep.out, j.r2.keep.retryAfter, tc.want, tc.retry)
		}
	}
}

// keepOneShot runs one unattended agy job over the fake Keep server, which
// leases entries in order and refuses per errs (leaseErr: every request),
// the engine exiting per exits; it returns the job's published result.
func keepOneShot(t *testing.T, entries, errs []string, exits []int, leaseErr string) (*fakeKeepServer, *scriptHerdr, result.Meta) {
	t.Helper()
	srv, herdr := startFakeKeepServer(t), &scriptHerdr{screen: "RESOURCE_EXHAUSTED: quota reached. Resets in 31h35m16s\n", exits: exits}
	srv.leaseErr, srv.leaseErrs = leaseErr, errs
	for _, e := range entries {
		srv.leases = append(srv.leases, KeepLease{LeaseID: "l-" + e, EntryID: e, Kind: "agy_cli", Home: filepath.Join(srv.dir, "l-"+e, "home")})
	}
	resDir := filepath.Join(t.TempDir(), "res")
	job, err := newKeepOneshotExec(t, srv, herdr, "agy", "agy-main").Start(newKeepOneshotGrant("agent-keep", "agy"), resDir)
	mustOK(t, err)
	<-job.Done()
	raw, err := os.ReadFile(filepath.Join(resDir, "meta.json"))
	mustOK(t, err)
	var m result.Meta
	mustOK(t, json.Unmarshal(raw, &m))
	return srv, herdr, m
}

// A job a cancel, fence or timeout ended is never failed over.
func TestKeepNoFailoverWhenEnded(t *testing.T) {
	j := &Job{r2: &r2{keep: &keepRunState{}, unattended: true}, e: &Executor{cfg: Config{KeepRoutes: map[string]string{"agy": "agy-main"}}}}
	j.in.Engine, j.reason = "agy", "timed_out"
	code := 1
	if j.keepFailover(&code, "", time.Second) {
		t.Fatal("a job with a kill reason was failed over")
	}
}

// A one-shot run a Keep entry refused for quota is re-run once inside the
// same job on a backup entry of the same route (its home staged, the first
// reported as a fleet-wide cooldown and released at once); a route whose
// backup finds nothing left, or with no entry at admission, ends the job as
// quota exhausted with no further engine run.
func TestKeepOneShotQuotaFailover(t *testing.T) {
	srv, herdr, m := keepOneShot(t, []string{"e1", "e2"}, nil, []int{1, 0}, "")
	if herdr.runs != 2 || herdr.req.Env["HOME"] != filepath.Join(srv.dir, "l-e2", "home") {
		t.Fatalf("runs = %d, last home %q", herdr.runs, herdr.req.Env["HOME"])
	}
	want := []fakeKeepReport{{"l-e1", "quota_exhausted", 86400}, {LeaseID: "l-e2", Outcome: "ok"}}
	if !slices.Equal(srv.reports, want) || !slices.Equal(srv.releasedIDs, []string{"l-e1", "l-e2"}) {
		t.Fatalf("reports %+v released %v", srv.reports, srv.releasedIDs)
	}
	if m.WrapperError != "" || m.ExitCode == nil || *m.ExitCode != 0 || m.Env.QuotaRetryAfterS != "" {
		t.Fatalf("meta = %+v", m)
	}
	srv, herdr, m = keepOneShot(t, []string{"e1"}, []string{"", "no entry available: resets in 2m30s"}, []int{1}, "")
	if herdr.runs != 1 || m.WrapperError != result.WrapQuotaExhausted || m.Env.QuotaRetryAfterS != "150" ||
		!slices.Equal(srv.releasedIDs, []string{"l-e1"}) || len(srv.reports) != 1 || srv.reports[0].Outcome != "quota_exhausted" {
		t.Fatalf("runs %d meta %+v released %v reports %+v", herdr.runs, m, srv.releasedIDs, srv.reports)
	}
	_, herdr, m = keepOneShot(t, nil, nil, nil, "all credentials are cooling down")
	if herdr.runs != 0 || m.WrapperError != result.WrapQuotaExhausted || m.Env.QuotaRetryAfterS != "1800" || m.ExitCode != nil {
		t.Fatalf("admission: runs %d meta %+v", herdr.runs, m)
	}
	srv, herdr, m = keepOneShot(t, []string{"e1", "e2"}, nil, []int{1, 1}, "")
	want = []fakeKeepReport{{"l-e1", "quota_exhausted", 86400}, {"l-e2", "quota_exhausted", 86400}}
	if herdr.runs != 2 || !slices.Equal(srv.reports, want) || m.WrapperError != result.WrapQuotaExhausted || m.Env.QuotaRetryAfterS != "86400" {
		t.Fatalf("attempt 2 exhausted: runs %d reports %+v meta %+v", herdr.runs, srv.reports, m)
	}
	srv, herdr, m = keepOneShot(t, []string{"e1"}, []string{"", "dial unix /tmp/keep.sock: connect: connection refused"}, []int{1}, "")
	if herdr.runs != 1 || m.WrapperError == result.WrapQuotaExhausted || m.Env.QuotaRetryAfterS != "" {
		t.Fatalf("transient backup: runs %d meta %+v", herdr.runs, m)
	}
}

// A busy entry is no exhaustion; an all-cooling route is, at its earliest wait ahead, rounded up.
func TestKeepExhaustedErrAndCoolingWindow(t *testing.T) {
	if isKeepExhaustedErr(errors.New("no entry available (a: full (32/32); b: cooling until 2026-12-12T17:18:48Z)")) ||
		isKeepExhaustedErr(errors.New("no entry available (a: bound to 16 other node(s))")) ||
		!isKeepExhaustedErr(errors.New("no entry available (a: cooling until 2026-12-12T17:18:48Z; b: cooling until 2026-12-12T23:16:41Z)")) {
		t.Fatal("a busy entry or an all-cooling route was classified wrong")
	}
	now := func() time.Time { return time.Date(2026, 12, 12, 17, 0, 0, 0, time.UTC) }
	text := "a: cooling until 2026-12-12T16:00:00Z; b: cooling until 2026-12-12T17:18:48Z; c: cooling until 2026-12-12T17:02:30.2Z"
	if got, _ := keepRetryWindowTrusted(text, now, keepQuotaRetryDefault); got != 151 {
		t.Errorf("cooling wait = %d, want 151 (the earliest ahead, rounded up)", got)
	}
}

// newKeepOneshotExec is newKeepExec for an unattended job: a jail to build
// its launch with (nothing runs it: the fake spawn-hc records the argv) and
// an L1 tier to reserve the job directory on.
func newKeepOneshotExec(t *testing.T, srv *fakeKeepServer, herdr *scriptHerdr, eng, route string) *Executor {
	t.Helper()
	l1, err := filepath.EvalSymlinks(t.TempDir())
	mustOK(t, err)
	emptyDir, empty := filepath.Join(t.TempDir(), "empty"), filepath.Join(t.TempDir(), "empty-file")
	mustOK(t, os.MkdirAll(emptyDir, 0o700))
	mustOK(t, os.WriteFile(empty, nil, 0o444))
	return newKeepExec(t, srv, herdr, eng, route, func(c *Config) {
		c.Tiers = tiers.New(tiers.Config{L1CapMB: 1 << 20, L1Roots: []string{l1}, FloorL1: func() uint64 { return 0 },
			Statfs: func(string) (hostdisk.Usage, error) {
				return hostdisk.Usage{TotalBytes: 1 << 40, AvailBytes: 1 << 39}, nil
			}})
		c.Jail = &Jail{Bwrap: "/usr/bin/bwrap", Empty: empty, EmptyDir: emptyDir}
	})
}

// newKeepOneshotGrant is a one-shot agy grant with its workspace.
func newKeepOneshotGrant(jobID, engine string) *proto.Grant {
	raw, _ := json.Marshal(proto.AgentGrantInputs{Engine: engine, PromptMode: "oneshot", InitialPrompt: "do it",
		Workspace: &proto.AgentWorkspace{Repo: "spawn", Base: strings.Repeat("a", 40)}})
	return &proto.Grant{V: 1, JobID: jobID, LeaseEpoch: 1, Kind: proto.JobKindAgent,
		Cost: map[string]int64{"agent_" + engine: 1, tiers.KeyL1: 64}, Inputs: raw}
}
