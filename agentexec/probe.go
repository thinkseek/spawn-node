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
	status, err := client.ServerStatus(ctx)
	if err != nil {
		return HerdrProbeResult{Socket: target, Error: err.Error()}
	}
	if status.Generation != ExpectedHerdrGeneration {
		return HerdrProbeResult{
			Socket:     target,
			Generation: status.Generation,
			Version:    status.Version,
			Error:      fmt.Sprintf("wire generation %d, want %d", status.Generation, ExpectedHerdrGeneration),
		}
	}
	if _, err := client.ListTerminals(ctx); err != nil {
		return HerdrProbeResult{
			Socket:     target,
			Generation: status.Generation,
			Version:    status.Version,
			Error:      err.Error(),
		}
	}
	return HerdrProbeResult{
		OK:         true,
		Socket:     target,
		Generation: status.Generation,
		Version:    status.Version,
	}
}

// ProbeEngine checks that the requested engine CLI exists and answers `--version`
// using a clean, credential-free subprocess environment.
func ProbeEngine(ctx context.Context, engine, binPath string) EngineProbeResult {
	res := EngineProbeResult{Engine: engine}
	if !proto.ValidEngine(engine) {
		res.Error = fmt.Sprintf("invalid engine name %q", engine)
		return res
	}
	resolved := strings.TrimSpace(binPath)
	if resolved == "" {
		lp, err := exec.LookPath(EngineBinary(engine, ""))
		if err != nil {
			res.Error = err.Error()
			return res
		}
		resolved = lp
	} else {
		fi, err := os.Stat(resolved)
		if err != nil {
			res.Error = err.Error()
			return res
		}
		if fi.IsDir() {
			res.Error = "engine binary path is a directory"
			return res
		}
	}
	res.Binary = resolved

	pCtx, cancel := context.WithTimeout(ctx, DefaultEngineProbeTimeout)
	defer cancel()
	cmd := exec.CommandContext(pCtx, resolved, "--version")
	pathEnv := os.Getenv("PATH")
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
