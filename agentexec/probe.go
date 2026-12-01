package agentexec

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"sort"
	"strings"
	"time"

	"github.com/thinkseek/spawn-node/agentobs"
	"github.com/thinkseek/spawn-node/proto"
)

// HerdrProbeResult summarizes spawn-hc UDS readiness without exposing secrets.
type HerdrProbeResult struct {
	OK         bool   `json:"ok"`
	Socket     string `json:"socket,omitempty"`
	Generation int    `json:"generation,omitempty"`
	Version    string `json:"version,omitempty"`
	Error      string `json:"error,omitempty"`
}

// DefaultEngineProbeTimeout bounds a single `<engine> --version` readiness check
// under full-suite parallel load.
const DefaultEngineProbeTimeout = 10 * time.Second

// EngineProbeResult summarizes one agent CLI binary readiness check (version only;
// zero credential files or env vars are ever inspected or reported).
type EngineProbeResult struct {
	Engine  string `json:"engine"`
	OK      bool   `json:"ok"`
	Binary  string `json:"binary,omitempty"`
	Version string `json:"version,omitempty"`
	Error   string `json:"error,omitempty"`
}

// ForbiddenDatabaseEnvVars returns sorted names of environment variables carrying
// database URLs or Postgres credentials without reading or returning values.
func ForbiddenDatabaseEnvVars(environ []string) []string {
	var found []string
	seen := map[string]bool{}
	for _, entry := range environ {
		k, _, ok := strings.Cut(entry, "=")
		if !ok || k == "" {
			continue
		}
		upper := strings.ToUpper(k)
		if strings.Contains(upper, "DATABASE_URL") || upper == "PGPASSWORD" || upper == "PGPASSFILE" {
			if !seen[k] {
				seen[k] = true
				found = append(found, k)
			}
		}
	}
	sort.Strings(found)
	return found
}

// CheckZeroDatabaseEnv enforces that worker environments never carry DB credentials.
func CheckZeroDatabaseEnv(environ []string) error {
	if vars := ForbiddenDatabaseEnvVars(environ); len(vars) > 0 {
		return fmt.Errorf("agentexec: forbidden database environment variable(s) %s in worker process", strings.Join(vars, ", "))
	}
	return nil
}

// ProbeHerdr validates live spawn-hc wire-v1 readiness over UDS.
func ProbeHerdr(ctx context.Context, sockPath string) HerdrProbeResult {
	target := sockPath
	if target == "" {
		cands := DiscoverHerdrSockets(os.Environ())
		if len(cands) == 0 {
			return HerdrProbeResult{Error: "no herdr-core socket found"}
		}
		target = cands[0]
	}
	if err := verifySocketOwnerAndMode(target, false); err != nil {
		return HerdrProbeResult{Socket: target, Error: err.Error()}
	}

	client := NewHerdrClient(target)
	// The wire generation is hello's (spawn-hc 0.1.22's server.status
	// carries none).
	hello, err := client.Hello(ctx)
	if err != nil {
		return HerdrProbeResult{Socket: target, Error: err.Error()}
	}
	res := HerdrProbeResult{Socket: target, Generation: hello.Generation, Version: hello.Version}
	if hello.Generation != ExpectedHerdrGeneration {
		res.Error = fmt.Sprintf("wire generation %d, want %d", hello.Generation, ExpectedHerdrGeneration)
		return res
	}
	status, err := client.ServerStatus(ctx)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	if res.Version == "" {
		res.Version = status.Version
	}
	if _, err := client.ListTerminals(ctx); err != nil {
		res.Error = err.Error()
		return res
	}
	res.OK = true
	return res
}

// ProbeEngine is ProbeEngineIn with the daemon's own PATH.
func ProbeEngine(ctx context.Context, engine, binPath string) EngineProbeResult {
	return ProbeEngineIn(ctx, engine, binPath, WorkerPath(""))
}

// ProbeEngineIn resolves engine's binary in the workers' PATH
// (ResolveEngine: binPath, else the engine's name) and checks it answers
// `--version` in a clean, credential-free environment. Binary is the
// resolved path every launch of the engine then runs.
func ProbeEngineIn(ctx context.Context, engine, binPath, path string) EngineProbeResult {
	res := EngineProbeResult{Engine: engine}
	if !proto.ValidEngine(engine) {
		res.Error = fmt.Sprintf("invalid engine name %q", engine)
		return res
	}
	resolved, err := ResolveEngine(engine, binPath, path)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	res.Binary = resolved

	pCtx, cancel := context.WithTimeout(ctx, DefaultEngineProbeTimeout)
	defer cancel()
	cmd := exec.CommandContext(pCtx, resolved, "--version")
	pathEnv := path // the workers' PATH, as at launch
	if pathEnv == "" {
		pathEnv = "/usr/local/bin:/usr/bin:/bin"
	}
	cmd.Env = []string{
		"PATH=" + pathEnv,
		"LC_ALL=C",
		"NO_COLOR=1",
	}
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Run(); err != nil {
		msg := firstLineLimited(out.String(), 160)
		if msg != "" {
			res.Error = fmt.Sprintf("%v: %s", err, msg)
		} else {
			res.Error = err.Error()
		}
		return res
	}
	res.Version = firstLineLimited(out.String(), 128)
	res.OK = true
	return res
}

func firstLineLimited(s string, maxLen int) string {
	s = strings.TrimSpace(s)
	if idx := strings.IndexByte(s, '\n'); idx >= 0 {
		s = strings.TrimSpace(s[:idx])
	}
	return agentobs.TruncateUTF8(agentobs.RedactString(s), maxLen)
}
