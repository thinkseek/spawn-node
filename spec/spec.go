// Package spec builds the node's spec (section 3.3): the exact bytes the
// node registers with POST /node/v1/spec, and their SHA-256, which every
// beat names as spec_sha256. Key order is fixed so that the same facts
// always give the same bytes (the gateway hashes the bytes it received; it
// never re-serialises).
package spec

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"path/filepath"
	"regexp"
	"slices"
	"sort"

	"github.com/thinkseek/spawn-node/proto"
)

// KV is one key of an ordered object.
type KV[T any] struct {
	K string
	V T
}

// Ordered is a JSON object that keeps its key order.
type Ordered[T any] []KV[T]

// Get returns the value of k.
func (o Ordered[T]) Get(k string) (T, bool) {
	for _, kv := range o {
		if kv.K == k {
			return kv.V, true
		}
	}
	var zero T
	return zero, false
}

// Set replaces the value of k, or appends it.
func (o *Ordered[T]) Set(k string, v T) {
	for i := range *o {
		if (*o)[i].K == k {
			(*o)[i].V = v
			return
		}
	}
	*o = append(*o, KV[T]{k, v})
}

// MarshalJSON writes the keys in order.
func (o Ordered[T]) MarshalJSON() ([]byte, error) {
	var b bytes.Buffer
	b.WriteByte('{')
	for i, kv := range o {
		if i > 0 {
			b.WriteByte(',')
		}
		k, err := marshal(kv.K)
		if err != nil {
			return nil, err
		}
		v, err := marshal(kv.V)
		if err != nil {
			return nil, err
		}
		b.Write(k)
		b.WriteByte(':')
		b.Write(v)
	}
	b.WriteByte('}')
	return b.Bytes(), nil
}

// UnmarshalJSON reads an object keeping its key order.
func (o *Ordered[T]) UnmarshalJSON(b []byte) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return errors.New("want an object")
	}
	out := Ordered[T]{}
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return err
		}
		var v T
		if err := dec.Decode(&v); err != nil {
			return err
		}
		out = append(out, KV[T]{t.(string), v})
	}
	if _, err := dec.Token(); err != nil {
		return err
	}
	*o = out
	return nil
}

func marshal(v any) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(b.Bytes(), []byte("\n")), nil
}

// Resources is resources_total.
type Resources struct {
	Cores  int64 `json:"cores"`
	MemMB  int64 `json:"mem_mb"`
	DiskMB int64 `json:"disk_mb"`
}

// HoldKeys is the order of the known `holds` keys (section 3.4); other
// keys follow, sorted.
var HoldKeys = []string{"registry", "web_lock", "toolchain", "pg"}

// Spec is the node's spec, fields in the order of section 3.3.
type Spec struct {
	V               int               `json:"v"`
	Name            string            `json:"name"`
	CellID          string            `json:"cell_id"`
	Labels          []string          `json:"labels"`
	ResourcesTotal  Resources         `json:"resources_total"`
	CapacitiesTotal Ordered[int64]    `json:"capacities_total"`
	TmpfsBudgetMB   int64             `json:"tmpfs_budget_mb"`
	GateCapMB       int64             `json:"gate_cap_mb,omitempty"`
	L0HeadroomMB    int64             `json:"l0_headroom_mb,omitempty"`
	Holds           Ordered[string]   `json:"holds"`
	Versions        Ordered[string]   `json:"versions,omitempty"`
	KeepAgentSocket string            `json:"keep_agent_socket,omitempty"`
	KeepRoutes      map[string]string `json:"keep_routes,omitempty"`
	// EngineModels: the models each engine accepts here (agent_engine_models).
	EngineModels map[string][]string `json:"engine_models,omitempty"`
}

var keepRouteRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

// ValidKeepRoute reports whether name matches Keep's route grammar
// ([a-z0-9][a-z0-9._-]{0,63}).
func ValidKeepRoute(name string) bool { return keepRouteRE.MatchString(name) }

// MaxEngineModels bounds the models agent_engine_models lists per engine.
const MaxEngineModels = 64

var engineModelRE = regexp.MustCompile(`^[A-Za-z0-9._:/@-]{1,128}$`)

// ValidateEngineModels validates optional agent_engine_models: each key a
// valid engine id with 1..MaxEngineModels distinct model strings (gateway
// paths or model ids).
func ValidateEngineModels(m map[string][]string) error {
	for _, eng := range slices.Sorted(maps.Keys(m)) {
		if !proto.ValidEngine(eng) {
			return fmt.Errorf("engine_models: invalid engine %q", eng)
		}
		seen := make(map[string]bool, len(m[eng]))
		for _, model := range m[eng] {
			if seen[model] || !engineModelRE.MatchString(model) {
				return fmt.Errorf("engine_models[%s]: invalid or duplicate model %q", eng, model)
			}
			seen[model] = true
		}
		if n := len(m[eng]); n == 0 || n > MaxEngineModels {
			return fmt.Errorf("engine_models[%s]: %d models, want 1..%d", eng, n, MaxEngineModels)
		}
	}
	return nil
}

// ValidateKeepConfig validates optional local keep-agent settings: any socket
// must be a clean absolute path below "/", every keep_routes entry must name a
// valid engine and Keep route, and non-empty keep_routes requires
// keep_agent_socket.
func ValidateKeepConfig(socket string, routes map[string]string) error {
	if socket != "" {
		if !filepath.IsAbs(socket) || filepath.Clean(socket) != socket || socket == "/" {
			return fmt.Errorf("keep_agent_socket %q must be a clean absolute path below /", socket)
		}
	}
	for eng, route := range routes {
		if !proto.ValidEngine(eng) {
			return fmt.Errorf("keep_routes: invalid engine %q", eng)
		}
		if !ValidKeepRoute(route) {
			return fmt.Errorf("keep_routes[%s]: invalid route %q", eng, route)
		}
	}
	if len(routes) > 0 && socket == "" {
		return errors.New("keep_routes requires keep_agent_socket")
	}
	return nil
}

// Parse reads a spec, keeping key orders.
func Parse(b []byte) (*Spec, error) {
	if err := proto.ValidateJSON(b); err != nil {
		return nil, fmt.Errorf("spec: %w", err)
	}
	var s Spec
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, fmt.Errorf("spec: %w", err)
	}
	if s.V != 1 {
		return nil, fmt.Errorf("spec: version %d", s.V)
	}
	if err := ValidateKeepConfig(s.KeepAgentSocket, s.KeepRoutes); err != nil {
		return nil, fmt.Errorf("spec: %w", err)
	}
	return &s, nil
}

// Clone is a deep copy.
func (s *Spec) Clone() *Spec {
	c := *s
	c.Labels = append([]string(nil), s.Labels...)
	c.CapacitiesTotal = append(Ordered[int64](nil), s.CapacitiesTotal...)
	c.Holds = append(Ordered[string](nil), s.Holds...)
	c.Versions = append(Ordered[string](nil), s.Versions...)
	c.KeepRoutes = maps.Clone(s.KeepRoutes)
	if s.EngineModels != nil { // nil stays nil (omitted on the wire)
		c.EngineModels = make(map[string][]string, len(s.EngineModels))
		for eng, models := range s.EngineModels {
			c.EngineModels[eng] = slices.Clone(models)
		}
	}
	return &c
}

// WithHolds returns a copy whose holds are h, in the canonical order.
func (s *Spec) WithHolds(h map[string]string) *Spec {
	c := s.Clone()
	c.Holds = CanonicalHolds(h)
	return c
}

// WithCapacities returns a copy whose capacities_total are replaced with caps.
func (s *Spec) WithCapacities(caps Ordered[int64]) *Spec {
	c := s.Clone()
	c.CapacitiesTotal = append(Ordered[int64](nil), caps...)
	return c
}

// WithVersions returns a copy whose versions are replaced with vers.
func (s *Spec) WithVersions(vers Ordered[string]) *Spec {
	c := s.Clone()
	c.Versions = append(Ordered[string](nil), vers...)
	return c
}

// CanonicalHolds orders a holds map: the known keys first, then the rest
// sorted. Empty values are dropped.
func CanonicalHolds(h map[string]string) Ordered[string] {
	out := Ordered[string]{}
	seen := map[string]bool{}
	for _, k := range HoldKeys {
		if v := h[k]; v != "" {
			out = append(out, KV[string]{k, v})
		}
		seen[k] = true
	}
	var rest []string
	for k, v := range h {
		if !seen[k] && v != "" {
			rest = append(rest, k)
		}
	}
	sort.Strings(rest)
	for _, k := range rest {
		out = append(out, KV[string]{k, h[k]})
	}
	return out
}

// HoldsMap is the spec's holds as a map.
func (s *Spec) HoldsMap() map[string]string {
	m := map[string]string{}
	for _, kv := range s.Holds {
		m[kv.K] = kv.V
	}
	return m
}

// Platform label tokens. The canonical hold values are the ones the gateway
// derives (os: linux|macos; arch: x86_64|aarch64); the aliases are accepted
// because enrollment and older specs may carry runtime.GOOS/runtime.GOARCH
// spellings (darwin, macos, amd64, arm64).
const (
	labelOSLinux  = "linux"
	labelOSDarwin = "darwin"
	labelOSMacOS  = "macos"

	labelArchX8664   = "x86_64"
	labelArchAMD64   = "amd64"
	labelArchAArch64 = "aarch64"
	labelArchARM64   = "arm64"
)

// DerivedPlatformHolds derives the platform holds "os" and "arch" from
// Labels, matching the gateway's spawn_node_effective_holds(p_spec) and
// spawn_core::node_proto::spec::NodeSpec::effective_holds.
//
// Each family is emitted only when exactly one side of its alias pair is
// present among the labels:
//
//   - OS: a lone linux label yields os=linux; a lone darwin/macos label
//     yields os=macos; both families (contradictory) or neither omit "os".
//   - Arch: a lone x86_64/amd64 label yields arch=x86_64; a lone
//     aarch64/arm64 label yields arch=aarch64; both families or neither
//     omit "arch".
//
// The returned map is fresh on every call and never mutates the spec.
func (s *Spec) DerivedPlatformHolds() map[string]string {
	out := map[string]string{}
	var hasLinux, hasMacOS bool
	var hasX86, hasArm bool
	for _, label := range s.Labels {
		switch label {
		case labelOSLinux:
			hasLinux = true
		case labelOSDarwin, labelOSMacOS:
			hasMacOS = true
		case labelArchX8664, labelArchAMD64:
			hasX86 = true
		case labelArchAArch64, labelArchARM64:
			hasArm = true
		}
	}
	switch {
	case hasLinux && !hasMacOS:
		out["os"] = labelOSLinux
	case hasMacOS && !hasLinux:
		out["os"] = labelOSMacOS
	}
	switch {
	case hasX86 && !hasArm:
		out["arch"] = labelArchX8664
	case hasArm && !hasX86:
		out["arch"] = labelArchAArch64
	}
	return out
}

// EffectiveHoldsMap returns the spec's explicit HoldsMap with the
// label-derived platform holds ("os", "arch") filled in only for keys the
// explicit holds do not contain. Key presence, not a non-empty value,
// decides precedence: an explicit holds.os/holds.arch present with an empty
// value is preserved as "" and suppresses label derivation, matching the
// gateway's `not (spec.holds ? 'os')` and the Rust `holds.os.is_none()`.
// Explicit non-empty holds likewise win, exactly as the gateway's
// effective_holds merges them. The result is a fresh map; the spec's
// ordered Holds and the map returned by HoldsMap are never modified.
func (s *Spec) EffectiveHoldsMap() map[string]string {
	m := s.HoldsMap()
	for key, value := range s.DerivedPlatformHolds() {
		if _, exists := m[key]; !exists {
			m[key] = value
		}
	}
	return m
}

// Marshal is the spec's exact bytes: compact, no HTML escaping, the key
// order of section 3.3, versions omitted when empty, at most 64 KiB.
func (s *Spec) Marshal() ([]byte, error) {
	c := s.Clone()
	c.V = 1
	if err := ValidateKeepConfig(c.KeepAgentSocket, c.KeepRoutes); err != nil {
		return nil, fmt.Errorf("spec: %w", err)
	}
	if c.Labels == nil {
		c.Labels = []string{}
	}
	if c.CapacitiesTotal == nil {
		c.CapacitiesTotal = Ordered[int64]{}
	}
	if c.Holds == nil {
		c.Holds = Ordered[string]{}
	}
	b, err := marshal(c)
	if err != nil {
		return nil, err
	}
	if len(b) > proto.MaxSpecBody {
		return nil, errors.New("spec: over 64 KiB")
	}
	if err := proto.ValidateJSON(b); err != nil {
		return nil, err
	}
	return b, nil
}

// SHA256 is the hex SHA-256 of the spec's bytes (spec_sha256).
func (s *Spec) SHA256() (string, error) {
	b, err := s.Marshal()
	if err != nil {
		return "", err
	}
	return proto.SHA256Hex(b), nil
}

// Pools is capacities_total as the beat's pools (free = total; the beat
// subtracts what leases hold).
func (s *Spec) Pools() proto.Pools {
	var p proto.Pools
	for _, kv := range s.CapacitiesTotal {
		p = append(p, proto.Pool{Name: kv.K, Free: kv.V, Total: kv.V})
	}
	return p
}
