package front

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
)

// FrontServicesConfig configures running one or more front roles (`edge`, `node`,
// `outbound`) concurrently within a single `spawn-node front` invocation.
type FrontServicesConfig struct {
	Roles    []string
	Edge     Config
	NodeGW   NodeGWConfig
	Outbound OutboundConfig
}

// ParseServeRoles parses a comma-separated `--serve` flag (supporting `edge`,
// `node`, and `outbound` in any non-empty deduplicated order).
func ParseServeRoles(spec string) ([]string, error) {
	if strings.TrimSpace(spec) == "" {
		return nil, errors.New("front: --serve requires one or more of edge,node,outbound")
	}
	seen := make(map[string]struct{})
	var roles []string
	for _, raw := range strings.Split(spec, ",") {
		role := strings.TrimSpace(raw)
		switch role {
		case "edge", "node", "outbound":
		default:
			return nil, fmt.Errorf("front: unsupported --serve role %q (want edge, node, or outbound)", role)
		}
		if _, dup := seen[role]; dup {
			return nil, fmt.Errorf("front: duplicate --serve role %q", role)
		}
		seen[role] = struct{}{}
		roles = append(roles, role)
	}
	return roles, nil
}

// RunServices starts all requested front roles and cancels the shared context if
// any role fails. Zero `*DATABASE_URL*` environment variables are allowed.
func RunServices(ctx context.Context, cfg FrontServicesConfig) error {
	if err := CheckZeroDatabaseEnv(os.Environ()); err != nil {
		return err
	}
	if len(cfg.Roles) == 0 {
		return errors.New("front: no serve roles specified")
	}

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var wg sync.WaitGroup
	errCh := make(chan error, len(cfg.Roles))

	for _, role := range cfg.Roles {
		role := role
		wg.Add(1)
		go func() {
			defer wg.Done()
			var err error
			switch role {
			case "edge":
				err = ListenAndServe(runCtx, cfg.Edge)
			case "node":
				err = ListenAndServeNodeGW(runCtx, cfg.NodeGW)
			case "outbound":
				err = ListenAndServeOutbound(runCtx, cfg.Outbound)
			default:
				err = fmt.Errorf("front: unknown role %q", role)
			}
			if err != nil && !errors.Is(err, context.Canceled) {
				errCh <- err
				cancel()
			}
		}()
	}

	wg.Wait()
	close(errCh)
	for err := range errCh {
		if err != nil {
			return err
		}
	}
	return nil
}
