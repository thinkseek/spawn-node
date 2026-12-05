package agentexec

import (
	"context"
	"fmt"
	"os"
	"sync"

	"github.com/thinkseek/spawn-node/agentobs"
	"github.com/thinkseek/spawn-node/proto"
)

type routeKind uint8

const (
	routeKindHerdr routeKind = iota + 1
	routeKindTmux
	routeKindT3
	routeKindBare
	routeKindContainer
)

type universalRoute struct {
	kind      routeKind
	origin    proto.BridgeTerminalOrigin
	hasTtyd   bool
	tmux      tmuxPaneTarget
	t3        t3ThreadSummaryTarget
	bare      bareProcTarget
	container containerProcTarget
}

type activeTtydWindowLease struct {
	paneID string
	count  int
}

// CompositeDiscovery unifies herdr-core managed/unmanaged terminals with host
// tmux panes, local T3 Code threads, standalone OS agent processes, and
// container processes while strictly enforcing observe-first & non-injection
// boundaries (only explicit Owner ttyd attach on tmux panes when enabled).
type CompositeDiscovery struct {
	herdr      *HerdrDiscovery
	procs      *HostProcCache
	t3         *T3Detector
	containers *containerDiscoverCache
	tmuxBin    string
	ttydBin    string
	claudeDir  string

	mu     sync.RWMutex
	routes map[string]universalRoute

	ttydMu            sync.Mutex
	activeTtydWindows map[string]activeTtydWindowLease
}

// NewCompositeDiscovery constructs a universal terminal discovery backend
// backed by HerdrDiscovery plus host-wide external agent detectors.
func NewCompositeDiscovery(explicitHerdrSocket string) *CompositeDiscovery {
	return &CompositeDiscovery{
		herdr:             NewHerdrDiscovery(explicitHerdrSocket),
		procs:             NewHostProcCache(defaultHostProcTTL, nil),
		t3:                NewT3Detector(),
		containers:        newContainerDiscoverCache(),
		tmuxBin:           resolveExternalBinary("tmux"),
		ttydBin:           resolveExternalBinary("ttyd"),
		claudeDir:         defaultClaudeDir(),
		routes:            map[string]universalRoute{},
		activeTtydWindows: map[string]activeTtydWindowLease{},
	}
}

// Close releases detector resources (such as revoking any ephemeral T3 auth session).
func (d *CompositeDiscovery) Close() error {
	if d == nil || d.t3 == nil {
		return nil
	}
	return d.t3.Close()
}

// ListTerminals runs all host detectors in bounded time, deduplicates overlapping
// PIDs in priority order (HerdrTerminal > T3Thread > TmuxPane > BareProcess > ContainerProcess),
// scrubs all string fields via agentobs.RedactString, and caches target routes.
func (d *CompositeDiscovery) ListTerminals(ctx context.Context) ([]proto.NodeTerminalSummary, error) {
	if d == nil {
		return nil, nil
	}
	var (
		wg         sync.WaitGroup
		herdrItems []proto.NodeTerminalSummary
		herdrErr   error
		procSnap   *HostProcSnapshot
		ctrRes     containerDiscoverResult
	)
	wg.Add(3)
	go func() {
		defer wg.Done()
		if d.herdr != nil {
			herdrItems, herdrErr = d.herdr.ListTerminals(ctx)
		}
	}()
	go func() {
		defer wg.Done()
		procSnap = d.procs.Snapshot(ctx)
	}()
	go func() {
		defer wg.Done()
		if d.containers != nil {
			ctrRes = d.containers.Discover(ctx)
		}
	}()
	wg.Wait()

	if procSnap == nil {
		procSnap = NewHostProcSnapshot(nil, d.procs.nowFn())
	}

	var (
		claudeMap map[int]ClaudeSessionInfo
		t3Res     t3DiscoverResult
		tmuxRes   tmuxDiscoverResult
		wg2       sync.WaitGroup
	)
	wg2.Add(2)
	go func() {
		defer wg2.Done()
		if d.t3 != nil {
			t3Res = d.t3.Discover(ctx, procSnap)
		}
	}()
	go func() {
		defer wg2.Done()
		claudeMap = scanClaudeSessionsAt(d.claudeDir, procSnap, d.procs.nowFn())
		tmuxRes = discoverTmuxPanes(ctx, procSnap, claudeMap, d.tmuxBin, d.ttydBin)
	}()
	wg2.Wait()

	claimed := map[int]struct{}{}
	for pid := range procSnap.SelfSubtree {
		claimed[pid] = struct{}{}
	}
	newRoutes := map[string]universalRoute{}
	out := make([]proto.NodeTerminalSummary, 0, len(herdrItems)+len(t3Res.Summaries)+len(tmuxRes.Summaries))
	seenLocal := map[string]struct{}{}

	appendSummary := func(s proto.NodeTerminalSummary, route universalRoute) {
		scrubSummaryStrings(&s)
		s.Normalize()
		if err := s.Validate(); err != nil {
			return
		}
		if _, dup := seenLocal[s.Local]; dup {
			return
		}
		seenLocal[s.Local] = struct{}{}
		newRoutes[s.Local] = route
		out = append(out, s)
	}

	// 1. Priority 1: HerdrTerminal
	for _, h := range herdrItems {
		if h.State.PID != nil && *h.State.PID > 0 {
			for pid := range procSnap.DescendantPIDs(int(*h.State.PID)) {
				claimed[pid] = struct{}{}
			}
			claimed[int(*h.State.PID)] = struct{}{}
		}
		appendSummary(h, universalRoute{kind: routeKindHerdr, origin: h.Origin})
	}

	// 2. Priority 2: T3Thread (claim T3 server subtree when MCP discovery succeeded)
	for pid := range t3Res.ClaimedPID {
		claimed[pid] = struct{}{}
	}
	for _, t := range t3Res.Summaries {
		tgt := t3Res.Targets[t.Local]
		appendSummary(t, universalRoute{kind: routeKindT3, origin: t.Origin, t3: tgt})
	}

	// 3. Priority 3: TmuxPane
	for _, tm := range tmuxRes.Summaries {
		tgt := tmuxRes.Targets[tm.Local]
		// Skip tmux pane if its agent PID is already claimed by Herdr/T3.
		if tm.State.PID != nil {
			if _, alreadyClaimed := claimed[int(*tm.State.PID)]; alreadyClaimed {
				continue
			}
		}
		for pid := range procSnap.DescendantPIDs(tgt.PanePID) {
			claimed[pid] = struct{}{}
		}
		appendSummary(tm, universalRoute{
			kind:    routeKindTmux,
			origin:  tm.Origin,
			hasTtyd: tm.ControlMode.Mode == "observe_with_ttyd",
			tmux:    tgt,
		})
	}

	// 4. Priority 4: BareProcess
	bareRes := discoverBareProcesses(procSnap, claudeMap, claimed)
	for pid := range bareRes.ClaimedPID {
		claimed[pid] = struct{}{}
	}
	for _, bp := range bareRes.Summaries {
		tgt := bareRes.Targets[bp.Local]
		appendSummary(bp, universalRoute{kind: routeKindBare, origin: bp.Origin, bare: tgt})
	}

	// 5. Priority 5: ContainerProcess
	for _, cs := range ctrRes.Summaries {
		tgt := ctrRes.Targets[cs.Local]
		if _, alreadyClaimed := claimed[tgt.PID]; alreadyClaimed {
			continue
		}
		appendSummary(cs, universalRoute{kind: routeKindContainer, origin: cs.Origin, container: tgt})
	}

	d.mu.Lock()
	d.routes = newRoutes
	d.mu.Unlock()

	if len(out) == 0 && herdrErr != nil {
		return nil, herdrErr
	}
	return out, nil
}

func (d *CompositeDiscovery) lookupRoute(ctx context.Context, local string) (universalRoute, bool) {
	d.mu.RLock()
	route, ok := d.routes[local]
	d.mu.RUnlock()
	if ok {
		return route, true
	}
	// Refresh once on cache miss for external targets.
	if _, err := d.ListTerminals(ctx); err != nil {
		return universalRoute{}, false
	}
	d.mu.RLock()
	route, ok = d.routes[local]
	d.mu.RUnlock()
	return route, ok
}

// Snapshot returns an observe-only snapshot for local under the requested scope.
func (d *CompositeDiscovery) Snapshot(ctx context.Context, local string, scope proto.BridgeScope) (*proto.RemoteRawSnapshot, *proto.BridgeRpcError) {
	if !proto.IsSafeLocalTerminal(local) {
		return nil, &proto.BridgeRpcError{Status: 400, Kind: "invalid_params", Message: "invalid terminal identifier"}
	}
	route, ok := d.lookupRoute(ctx, local)
	if !ok {
		if d.herdr != nil {
			return d.herdr.Snapshot(ctx, local, scope)
		}
		return nil, &proto.BridgeRpcError{Status: 404, Kind: "not_found", Message: fmt.Sprintf("unknown terminal %s", local)}
	}
	if scope == proto.BridgeScopeSpawnManagedOnly && route.origin.Kind != "spawn_managed" {
		return nil, &proto.BridgeRpcError{Status: 403, Kind: "forbidden_external", Message: "external terminal requires full owner access"}
	}
	switch route.kind {
	case routeKindHerdr:
		if d.herdr == nil {
			return nil, &proto.BridgeRpcError{Status: 503, Kind: "unavailable", Message: "herdr discovery unavailable"}
		}
		return d.herdr.Snapshot(ctx, local, scope)
	case routeKindTmux:
		return buildTmuxSnapshot(ctx, d.tmuxBin, route.tmux)
	case routeKindT3:
		if d.t3 == nil {
			return nil, &proto.BridgeRpcError{Status: 503, Kind: "unavailable", Message: "t3 detector unavailable"}
		}
		return d.t3.Snapshot(ctx, route.t3)
	case routeKindBare:
		return buildBareProcSnapshot(ctx, route.bare)
	case routeKindContainer:
		return buildContainerSnapshot(route.container)
	default:
		return nil, &proto.BridgeRpcError{Status: 404, Kind: "not_found", Message: fmt.Sprintf("unknown terminal %s", local)}
	}
}

// ExecuteRPC fails closed (409 read_only) for EVERY non-Herdr carrier so
// unmanaged agents can never receive programmatic approvals, text injection,
// keys, or interrupts.
func (d *CompositeDiscovery) ExecuteRPC(
	ctx context.Context,
	local string,
	scope proto.BridgeScope,
	cmd proto.BridgeRpcCommand,
) (*proto.BridgeRpcResult, *proto.BridgeRpcError) {
	if !proto.IsSafeLocalTerminal(local) {
		return nil, &proto.BridgeRpcError{Status: 400, Kind: "invalid_params", Message: "invalid terminal identifier"}
	}
	route, ok := d.lookupRoute(ctx, local)
	if !ok {
		if d.herdr != nil {
			return d.herdr.ExecuteRPC(ctx, local, scope, cmd)
		}
		return nil, &proto.BridgeRpcError{Status: 404, Kind: "not_found", Message: fmt.Sprintf("unknown terminal %s", local)}
	}
	if scope == proto.BridgeScopeSpawnManagedOnly && route.origin.Kind != "spawn_managed" {
		return nil, &proto.BridgeRpcError{Status: 403, Kind: "forbidden_external", Message: "external terminal requires full owner access"}
	}
	if route.kind != routeKindHerdr {
		return nil, &proto.BridgeRpcError{
			Status:  409,
			Kind:    "read_only",
			Message: "unmanaged agent is observe-only; actions are disabled",
		}
	}
	if d.herdr == nil {
		return nil, &proto.BridgeRpcError{Status: 503, Kind: "unavailable", Message: "herdr discovery unavailable"}
	}
	return d.herdr.ExecuteRPC(ctx, local, scope, cmd)
}

// OpenObserveAttach opens a passive read-only stream for Herdr terminals or host tmux panes.
func (d *CompositeDiscovery) OpenObserveAttach(
	ctx context.Context,
	local string,
	scope proto.BridgeScope,
	cols, rows uint16,
) (agentobs.ObserveStream, bool, *proto.BridgeRpcError) {
	if !proto.IsSafeLocalTerminal(local) {
		return nil, false, &proto.BridgeRpcError{Status: 400, Kind: "invalid_params", Message: "invalid terminal identifier"}
	}
	route, ok := d.lookupRoute(ctx, local)
	if !ok {
		if d.herdr != nil {
			return d.herdr.OpenObserveAttach(ctx, local, scope, cols, rows)
		}
		return nil, false, &proto.BridgeRpcError{Status: 404, Kind: "not_found", Message: fmt.Sprintf("unknown terminal %s", local)}
	}
	if scope == proto.BridgeScopeSpawnManagedOnly && route.origin.Kind != "spawn_managed" {
		return nil, false, &proto.BridgeRpcError{Status: 403, Kind: "forbidden_external", Message: "external terminal requires full owner access"}
	}
	switch route.kind {
	case routeKindHerdr:
		if d.herdr == nil {
			return nil, false, &proto.BridgeRpcError{Status: 503, Kind: "unavailable", Message: "herdr discovery unavailable"}
		}
		return d.herdr.OpenObserveAttach(ctx, local, scope, cols, rows)
	case routeKindTmux:
		return openTmuxObserveStream(ctx, d.tmuxBin, route.tmux, cols, rows)
	default:
		return nil, false, &proto.BridgeRpcError{
			Status:  409,
			Kind:    "observe_snapshot_only",
			Message: "terminal carrier supports snapshot observation only",
		}
	}
}

func (d *CompositeDiscovery) acquireTtydWindowLease(socket, windowID, paneID string) (func(), *proto.BridgeRpcError) {
	key := socket + "\x00" + windowID
	d.ttydMu.Lock()
	if d.activeTtydWindows == nil {
		d.activeTtydWindows = make(map[string]activeTtydWindowLease)
	}
	if cur, ok := d.activeTtydWindows[key]; ok && cur.count > 0 && cur.paneID != paneID {
		d.ttydMu.Unlock()
		return nil, &proto.BridgeRpcError{
			Status:  409,
			Kind:    "pane_conflict",
			Message: "another active ttyd session is attached to a different pane in this tmux window",
		}
	}
	cur := d.activeTtydWindows[key]
	cur.paneID = paneID
	cur.count++
	d.activeTtydWindows[key] = cur
	d.ttydMu.Unlock()

	var once sync.Once
	return func() {
		once.Do(func() {
			d.ttydMu.Lock()
			defer d.ttydMu.Unlock()
			if d.activeTtydWindows == nil {
				return
			}
			cur, ok := d.activeTtydWindows[key]
			if !ok {
				return
			}
			cur.count--
			if cur.count <= 0 {
				delete(d.activeTtydWindows, key)
			} else {
				d.activeTtydWindows[key] = cur
			}
		})
	}, nil
}

// OpenInteractiveAttach starts an ephemeral single-client UDS ttyd bridge
// strictly for Owner-scoped host tmux panes when ttyd is available.
func (d *CompositeDiscovery) OpenInteractiveAttach(
	ctx context.Context,
	local string,
	scope proto.BridgeScope,
	cols, rows uint16,
) (agentobs.InteractiveStream, bool, *proto.BridgeRpcError) {
	if !proto.IsSafeLocalTerminal(local) {
		return nil, false, &proto.BridgeRpcError{Status: 400, Kind: "invalid_params", Message: "invalid terminal identifier"}
	}
	if scope != proto.BridgeScopeAll {
		return nil, false, &proto.BridgeRpcError{Status: 403, Kind: "forbidden_external", Message: "interactive ttyd requires full owner access"}
	}
	route, ok := d.lookupRoute(ctx, local)
	if !ok {
		return nil, false, &proto.BridgeRpcError{Status: 404, Kind: "not_found", Message: fmt.Sprintf("unknown terminal %s", local)}
	}
	if route.kind != routeKindTmux {
		return nil, false, &proto.BridgeRpcError{
			Status:  409,
			Kind:    "unsupported_interactive",
			Message: "ephemeral ttyd attach is supported only for tmux_pane targets",
		}
	}
	if !route.hasTtyd || d.ttydBin == "" {
		return nil, false, &proto.BridgeRpcError{
			Status:  409,
			Kind:    "unsupported_interactive",
			Message: "ttyd binary is not available on this host",
		}
	}
	target := route.tmux
	if target.Socket != "" {
		safeSock, err := validateSafeTmuxSocketPath(target.Socket, os.Getuid())
		if err != nil {
			return nil, false, &proto.BridgeRpcError{
				Status:  403,
				Kind:    "unsafe_socket",
				Message: fmt.Sprintf("refusing unsafe tmux socket path: %v", err),
			}
		}
		target.Socket = safeSock
	}
	release, rpcErr := d.acquireTtydWindowLease(target.Socket, target.WindowID, target.PaneID)
	if rpcErr != nil {
		return nil, false, rpcErr
	}
	return openTtydTmuxStreamWithRelease(ctx, d.ttydBin, d.tmuxBin, target, cols, rows, release)
}

func scrubSummaryStrings(s *proto.NodeTerminalSummary) {
	s.Title = sanitizeWireText(agentobs.RedactString(s.Title))
	s.Cwd = sanitizeWireText(agentobs.RedactString(s.Cwd))
	if len(s.Argv) > 0 {
		s.Argv = redactStringSlice(s.Argv)
	}
	if len(s.Labels) > 0 {
		clean := make(map[string]string, len(s.Labels))
		for k, v := range s.Labels {
			ck := sanitizeWireText(agentobs.RedactString(k))
			cv := sanitizeWireText(agentobs.RedactString(v))
			if ck != "" {
				clean[ck] = cv
			}
		}
		s.Labels = clean
	}
}

var _ = os.Getuid
