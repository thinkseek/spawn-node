package agentexec

import (
	"context"
	"regexp"
	"strings"
	"time"

	"github.com/thinkseek/spawn-node/agentobs"
	"github.com/thinkseek/spawn-node/proto"
	"github.com/thinkseek/spawn-node/result"
)

// usageReportFlush bounds the wait for a usage report's acknowledgement: a
// diagnostic event never holds a completed result longer than this.
const usageReportFlush = 3 * time.Second

// emitUsageReport queues one execution attempt's usage-source report when
// the gateway advertised the extension. It runs after the run ended and
// its Keep outcome is known, so it can name the source, the missing-usage
// reason and the fault category beside the attempt, the requested and
// reported models and the redacted pool entry. The six-member model_usage
// events are untouched: a reader that does not know this kind skips it.
//
// Nothing here is ever fatal: a report that cannot be queued is logged and
// the result proceeds.
func (j *Job) emitUsageReport(r proto.UsageReport) {
	p := j.e.cfg.Pusher
	if p == nil || !p.UsageReportEnabled() || j.g.Kind != proto.JobKindAgent {
		return
	}
	ev, err := proto.BuildUsageReportEvent(j.e.cfg.BootID, j.localTerm, j.in.Engine, j.nativeSessionID(), r)
	if err != nil {
		j.logf("usage report not built: %v", err)
		return
	}
	id, ok, err := p.TryEnqueueUsage(j.localTerm, ev.SourceEventID, ev)
	if err != nil {
		j.logf("usage report not queued: %v", err)
		return
	}
	if !ok {
		j.logf("usage report not queued: the terminal's queue holds its usage cap")
		return
	}
	if st := j.r2; st != nil {
		st.lastUsageID = id
	}
	ctx, cancel := context.WithTimeout(j.ctx, usageReportFlush)
	defer cancel()
	if err := p.FlushThrough(ctx, j.localTerm, id); err != nil {
		j.logf("usage report not acknowledged before the result: %v", err)
	}
}

// Never copy an arbitrary grant, transcript or provider error into result
// metadata. Allow model ids and routed names, excluding paths and secrets.
var modelNameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*(?:[/:@][A-Za-z0-9][A-Za-z0-9._-]*)*$`)

func modelName(v string) string {
	if v == "" || len(v) > 128 || strings.Contains(v, "..") || strings.EqualFold(v, "unknown") || !modelNameRE.MatchString(v) || agentobs.RedactString(v) != v {
		return ""
	}
	return v
}

// usageReport builds the report for the run that just ended.
func (j *Job) usageReport(exitCode *int, wrapErr string) proto.UsageReport {
	st := j.r2
	now := j.e.cfg.Now().UnixMilli()
	r := proto.UsageReport{
		Attempt:        j.g.Attempt,
		RequestedModel: modelName(j.in.Model),
		SampledAtMs:    now,
	}
	hasNativeUsage := st != nil && ((claudeEngine(j.in.Engine) && st.configDir != "") || (agyEngine(j.in.Engine) && st.agyHome != "") || (codexEngine(j.in.Engine) && st.codexHome != ""))
	switch {
	case st != nil && st.quotaS != "":
		r.Source, r.Reason = proto.UsageReportUnavailable, proto.UsageReportNoEngine
	case !hasNativeUsage:
		r.Source, r.Reason = proto.UsageReportUnavailable, proto.UsageReportNoNativeUsage
	case j.usageFailed:
		r.Source = proto.UsageReportUnavailable
		if st.usageLines > 0 {
			r.Reason = proto.UsageReportNotDelivered
		} else {
			r.Reason = proto.UsageReportTranscriptUnreadable
		}
	case st.usageLines > 0:
		r.Source = proto.UsageReportNativeSession
	default:
		r.Source, r.Reason = proto.UsageReportUnavailable, proto.UsageReportTranscriptEmpty
	}
	if st != nil {
		r.ReportedModel = modelName(st.reportedModel)
		if st.keep != nil && st.keep.lease != nil {
			r.Account = redactPoolEntry(st.keep.lease.EntryID)
		}
	}
	r.Fault, r.QuotaResetAtMs = j.usageFault(exitCode, wrapErr, r.SampledAtMs)
	return r
}

// usageFault classifies how the run ended for the report: only a category
// the node's own source supports, and a recovery time only when that
// source named it explicitly. Ordinary throttling, explicit exhaustion,
// credential refusal and an unexplained exit stay distinct.
func (j *Job) usageFault(exitCode *int, wrapErr string, sampledAtMs int64) (string, int64) {
	st := j.r2
	wrapKind := SpawnUsageFaultWrapFaultKindWrapNone
	switch wrapErr {
	case result.WrapRateLimited:
		wrapKind = SpawnUsageFaultWrapFaultKindWrapRateLimited
	case result.WrapAuthFailure:
		wrapKind = SpawnUsageFaultWrapFaultKindWrapAuthFailure
	case result.WrapQuotaExhausted:
		wrapKind = SpawnUsageFaultWrapFaultKindWrapQuotaExhausted
	}
	hasQuotaS := false
	var quotaRetryS int64
	quotaTrusted := false
	if st != nil && st.quotaS != "" {
		hasQuotaS = true
		quotaRetryS, quotaTrusted = atoi64(st.quotaS), st.quotaTrusted
	}
	hasKeep := false
	keepKind := SpawnUsageFaultKeepFaultKindKeepNone
	var keepRetryS int64
	keepTrusted := false
	if st != nil && st.keep != nil {
		hasKeep = true
		switch st.keep.out {
		case "rate_limited":
			keepKind = SpawnUsageFaultKeepFaultKindKeepRateLimited
		case "quota_exhausted":
			keepKind = SpawnUsageFaultKeepFaultKindKeepQuotaExhausted
		case "auth_broken":
			keepKind = SpawnUsageFaultKeepFaultKindKeepAuthBroken
		}
		keepRetryS, keepTrusted = st.keep.retryAfter, st.keep.retryTrusted
	}
	nonzeroExitOrSignal := (exitCode != nil && *exitCode != 0) || j.signal() != nil
	res := SpawnUsageFaultDecideUsageFault(
		wrapKind,
		hasQuotaS,
		quotaRetryS,
		quotaTrusted,
		hasKeep,
		keepKind,
		keepRetryS,
		keepTrusted,
		j.getReason() != "",
		nonzeroExitOrSignal,
		sampledAtMs,
	)
	switch res.Fault {
	case SpawnUsageFaultUsageFaultKindFaultRateLimited:
		return proto.FaultRateLimited, res.ResetAtMs
	case SpawnUsageFaultUsageFaultKindFaultQuotaExhausted:
		return proto.FaultQuotaExhausted, res.ResetAtMs
	case SpawnUsageFaultUsageFaultKindFaultAuthFailure:
		return proto.FaultAuthFailure, res.ResetAtMs
	case SpawnUsageFaultUsageFaultKindFaultUnknownExit:
		return proto.FaultUnknownExit, res.ResetAtMs
	default:
		return "", 0
	}
}

// redactPoolEntry is the pool identity a report may carry: a digest of the
// Keep entry id, never the id itself (which is an account's slot and could
// hold a credential).
func redactPoolEntry(entry string) string {
	if entry == "" {
		return ""
	}
	return "keep:" + proto.SHA256Hex([]byte(entry))[:16]
}

func atoi64(s string) int64 {
	var n int64
	for _, r := range s {
		if r < '0' || r > '9' {
			return 0
		}
		n = n*10 + int64(r-'0')
	}
	return n
}

func (j *Job) bindNativeSession(sid string) {
	sid = strings.TrimSpace(sid)
	if sid == "" {
		return
	}
	j.mu.Lock()
	j.nativeSessID = sid
	j.mu.Unlock()
}

func (j *Job) nativeSessionID() string {
	j.mu.Lock()
	sid := j.nativeSessID
	j.mu.Unlock()
	return sid
}

func (j *Job) tailAgy(drain bool) (bool, error) {
	st := j.r2
	if st == nil || st.agyHome == "" || j.e.cfg.Pusher == nil {
		return true, nil
	}
	if st.agyTailer == nil {
		started := j.started
		if started.IsZero() && j.e.cfg.Now != nil {
			started = j.e.cfg.Now()
		}
		resumeID := j.in.ResumeNativeSessionID
		if resumeID == "" {
			resumeID = j.nativeSessionID()
		}
		if resumeID == "" {
			resumeID = st.session
		}
		// ACP always returns an exact sessionId from session/new before the
		// first prompt; wait for it instead of scanning a shared agyHome.
		if resumeID == "" && j.in.DriverKind == "acp" {
			return true, nil
		}
		if resumeID != "" {
			st.session = resumeID
		}
		st.agyTailer = agentobs.NewAgyTranscriptTailer(st.agyHome, started, resumeID)
		if st.restored > 0 {
			st.agyTailer.SeekOffset(st.restored)
		}
	}
	if len(st.pending) > 0 {
		if ok, perr := j.enqueuePendingUsage(drain); !ok || perr != nil {
			return false, perr
		}
	}
	p := j.e.cfg.Pusher
	if !drain {
		if maxQ := p.QueueCap(); maxQ > 0 && p.PendingUsage(j.localTerm) >= maxQ {
			return false, nil
		}
	}
	events, complete, err := st.agyTailer.Poll(drain)
	if sid := st.agyTailer.SessionID(); sid != "" && st.session != sid {
		st.session = sid
		j.mu.Lock()
		j.nativeSessID = sid
		j.mu.Unlock()
	}
	for _, aev := range events {
		if aev.Usage != nil {
			st.pending = append(st.pending, *aev.Usage)
			continue
		}
		entry, berr := agentobs.BuildAgyEvent(j.e.cfg.BootID, j.localTerm, "agy", aev)
		if berr != nil {
			j.logf("build agy event: %v", berr)
			continue
		}
		kept, eerr := p.EnqueueKept(j.localTerm, agentobs.UsageFidelity, entry.SourceEventID, entry)
		if eerr != nil {
			j.logf("enqueue agy event: %v", eerr)
			continue
		}
		if kept {
			j.mu.Lock()
			j.latestKey = entry.SourceEventID
			j.mu.Unlock()
		}
	}
	if len(st.pending) > 0 {
		if ok, perr := j.enqueuePendingUsage(drain); !ok || perr != nil {
			if perr != nil {
				return false, perr
			}
			return false, err
		}
	}
	return complete, err
}

func (j *Job) tailCodex(drain bool) (bool, error) {
	st := j.r2
	if st == nil || st.codexHome == "" || j.e.cfg.Pusher == nil {
		return true, nil
	}
	if st.codexTailer == nil {
		started := j.started
		if started.IsZero() && j.e.cfg.Now != nil {
			started = j.e.cfg.Now()
		}
		resumeID := j.in.ResumeNativeSessionID
		if resumeID == "" {
			resumeID = j.nativeSessionID()
		}
		if resumeID == "" {
			resumeID = st.session
		}
		// Codex app-server always returns thread.id from thread/start; wait
		// for it instead of scanning a shared codexHome.
		if resumeID == "" && j.in.DriverKind == "codex_appserver" {
			return true, nil
		}
		if resumeID != "" {
			st.session = resumeID
		}
		st.codexTailer = agentobs.NewCodexTranscriptTailer(st.codexHome, started, resumeID)
	}
	if len(st.pending) > 0 {
		if ok, perr := j.enqueuePendingUsage(drain); !ok || perr != nil {
			return false, perr
		}
	}
	lines, complete, err := st.codexTailer.Poll(drain)
	if sid := st.codexTailer.SessionID(); sid != "" && st.session != sid {
		st.session = sid
		j.mu.Lock()
		j.nativeSessID = sid
		j.mu.Unlock()
	}
	if len(lines) > 0 {
		st.pending = append(st.pending, lines...)
		if ok, perr := j.enqueuePendingUsage(drain); !ok || perr != nil {
			if perr != nil {
				return false, perr
			}
			return false, err
		}
	}
	return complete, err
}
