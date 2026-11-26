// Package power reads host AC and battery telemetry without cgo or third-party
// dependencies, matching `crates/spawn-cli/src/nodes/power.rs` semantics:
//   - macOS: `pmset -g batt`
//   - Linux: `/sys/class/power_supply/*` (skipping peripheral `scope=Device`)
//   - Desktop/VM/container with neither AC nor battery sensor returns nil.
package power

import (
	"context"
	"math/bits"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/thinkseek/spawn-node/proto"
)

// MovedPct is the minimum battery percentage delta that triggers an early heartbeat.
const MovedPct uint8 = 5

// MaxRemainingMins matches `proto.MaxRemainingMins` (`999_999_999`).
const MaxRemainingMins uint32 = proto.MaxRemainingMins

const pmsetTimeout = 2 * time.Second

// Probe samples the local machine's AC and battery telemetry, returning nil on
// hosts with no power sensors (desktops, VMs, containers).
func Probe() *proto.PowerTelemetry {
	return probePlatform(runtime.GOOS, "/sys/class/power_supply", runPMSet)
}

func probePlatform(goos, sysfsDir string, pmsetFn func() (string, bool)) *proto.PowerTelemetry {
	switch goos {
	case "darwin":
		if pmsetFn == nil {
			return nil
		}
		out, ok := pmsetFn()
		if !ok {
			return nil
		}
		return ParsePMSet(out)
	case "linux":
		return ReadSysfsDir(sysfsDir)
	default:
		return nil
	}
}

func runPMSet() (string, bool) {
	ctx, cancel := context.WithTimeout(context.Background(), pmsetTimeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, "pmset", "-g", "batt").Output()
	if err != nil {
		return "", false
	}
	return string(out), true
}

// Clone deep-copies p (returning nil when p is nil).
func Clone(p *proto.PowerTelemetry) *proto.PowerTelemetry {
	if p == nil {
		return nil
	}
	cp := *p
	if p.BatteryPct != nil {
		v := *p.BatteryPct
		cp.BatteryPct = &v
	}
	if p.RemainingMins != nil {
		v := *p.RemainingMins
		cp.RemainingMins = &v
	}
	return &cp
}

// MovedFrom reports whether cur differs enough from prev to justify an early
// heartbeat: telemetry/battery appeared or disappeared, AC state changed,
// charging state changed, or battery_pct shifted by at least MovedPct points.
func MovedFrom(cur, prev *proto.PowerTelemetry) bool {
	if cur == nil && prev == nil {
		return false
	}
	if cur == nil || prev == nil {
		return true
	}
	if cur.OnAC != prev.OnAC || cur.Charging != prev.Charging {
		return true
	}
	if cur.BatteryPct == nil && prev.BatteryPct == nil {
		return false
	}
	if (cur.BatteryPct == nil) != (prev.BatteryPct == nil) {
		return true
	}
	return absDiffUint8(*cur.BatteryPct, *prev.BatteryPct) >= MovedPct
}

func absDiffUint8(a, b uint8) uint8 {
	if a >= b {
		return a - b
	}
	return b - a
}

func clampMinutes(mins uint64) *uint32 {
	v := MaxRemainingMins
	if mins < uint64(MaxRemainingMins) {
		v = uint32(mins)
	}
	return &v
}

// ParsePMSet parses `pmset -g batt` output (macOS), matching `power.rs::pmset`.
func ParsePMSet(text string) *proto.PowerTelemetry {
	if text == "" {
		return nil
	}
	lines := strings.Split(text, "\n")
	var source string
	foundSource := false
	for _, line := range lines {
		if rest, ok := strings.CutPrefix(strings.TrimSpace(line), "Now drawing from"); ok {
			source = rest
			foundSource = true
			break
		}
	}
	if !foundSource {
		return nil
	}
	onAC := strings.Contains(source, "AC Power")

	var batteryLine string
	foundBattery := false
	for _, line := range lines {
		if strings.Contains(line, "InternalBattery") {
			batteryLine = line
			foundBattery = true
			break
		}
	}
	if !foundBattery {
		return &proto.PowerTelemetry{OnAC: onAC}
	}

	fields := batteryLine
	if _, after, ok := strings.Cut(batteryLine, ")"); ok {
		fields = after
	}
	fields = strings.TrimSpace(fields)

	parts := strings.Split(fields, ";")
	for i := range parts {
		parts[i] = strings.TrimSpace(parts[i])
	}

	var batteryPct *uint8
	if len(parts) > 0 {
		if rawPct, ok := strings.CutSuffix(parts[0], "%"); ok {
			if n, err := strconv.ParseUint(strings.TrimSpace(rawPct), 10, 8); err == nil && n <= 100 {
				v := uint8(n)
				batteryPct = &v
			}
		}
	}

	var state string
	if len(parts) > 1 {
		state = strings.ToLower(parts[1])
	}
	charging := state == "charging" || state == "finishing charge"

	var rest string
	if len(parts) > 2 {
		rest = strings.Join(parts[2:], ";")
	}
	var remainingMins *uint32
	for _, word := range strings.Fields(rest) {
		hrsStr, minStr, ok := strings.Cut(word, ":")
		if !ok {
			continue
		}
		hrs, err1 := strconv.ParseUint(hrsStr, 10, 64)
		mins, err2 := strconv.ParseUint(minStr, 10, 64)
		if err1 != nil || err2 != nil || mins >= 60 {
			continue
		}
		total := saturatingAdd(saturatingMul60(hrs), mins)
		if total > 0 || state == "discharging" {
			remainingMins = clampMinutes(total)
		}
		break
	}

	return &proto.PowerTelemetry{
		OnAC:          onAC,
		BatteryPct:    batteryPct,
		Charging:      charging,
		RemainingMins: remainingMins,
	}
}

func saturatingMul60(hrs uint64) uint64 {
	hi, lo := bits.Mul64(hrs, 60)
	if hi != 0 {
		return ^uint64(0)
	}
	return lo
}

func saturatingAdd(a, b uint64) uint64 {
	sum, carry := bits.Add64(a, b, 0)
	if carry != 0 {
		return ^uint64(0)
	}
	return sum
}

type sysfsSupply struct {
	kind         string
	hasOnline    bool
	online       bool
	status       string
	capacity     *uint8
	scope        string
	timeToEmptyS *uint64
	timeToFullS  *uint64
	energyNow    *uint64
	powerNow     *uint64
	chargeNow    *uint64
	currentNow   *uint64
}

func (s *sysfsSupply) applyAttr(key, value string) {
	value = strings.TrimSpace(value)
	parseU64 := func() *uint64 {
		n, err := strconv.ParseUint(value, 10, 64)
		if err != nil {
			return nil
		}
		return &n
	}
	switch strings.TrimSpace(key) {
	case "type":
		s.kind = value
	case "online":
		s.hasOnline = true
		s.online = value == "1"
	case "status":
		s.status = value
	case "capacity":
		if n, err := strconv.ParseUint(value, 10, 8); err == nil && n <= 100 {
			v := uint8(n)
			s.capacity = &v
		}
	case "scope":
		s.scope = value
	case "time_to_empty_now":
		s.timeToEmptyS = parseU64()
	case "time_to_full_now":
		s.timeToFullS = parseU64()
	case "energy_now":
		s.energyNow = parseU64()
	case "power_now":
		s.powerNow = parseU64()
	case "charge_now":
		s.chargeNow = parseU64()
	case "current_now":
		s.currentNow = parseU64()
	}
}

// ReadSysfsDir samples Linux `/sys/class/power_supply/*` entries cleanly in
// sorted directory order, ignoring peripheral (`scope=Device`) batteries.
func ReadSysfsDir(dir string) *proto.PowerTelemetry {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	sort.Strings(names)

	attrs := []string{
		"type", "online", "status", "capacity", "scope",
		"time_to_empty_now", "time_to_full_now",
		"energy_now", "power_now", "charge_now", "current_now",
	}
	supplies := make([]sysfsSupply, 0, len(names))
	for _, name := range names {
		subDir := filepath.Join(dir, name)
		fi, err := os.Stat(subDir)
		if err != nil || !fi.IsDir() {
			continue
		}
		var sup sysfsSupply
		anyAttr := false
		for _, attr := range attrs {
			raw, err := os.ReadFile(filepath.Join(subDir, attr))
			if err != nil {
				continue
			}
			anyAttr = true
			sup.applyAttr(attr, string(raw))
		}
		if anyAttr {
			supplies = append(supplies, sup)
		}
	}
	return summarizeSysfs(supplies)
}

// ParseSysfs parses the `supply <name>` / `<key>=<value>` text format matching `power.rs::sysfs`.
func ParseSysfs(text string) *proto.PowerTelemetry {
	if text == "" {
		return nil
	}
	var supplies []sysfsSupply
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "supply ") {
			supplies = append(supplies, sysfsSupply{})
			continue
		}
		if len(supplies) == 0 {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		supplies[len(supplies)-1].applyAttr(k, v)
	}
	return summarizeSysfs(supplies)
}

func summarizeSysfs(supplies []sysfsSupply) *proto.PowerTelemetry {
	var mains []sysfsSupply
	var battery *sysfsSupply
	for i := range supplies {
		s := &supplies[i]
		switch s.kind {
		case "Mains", "USB", "USB_C", "USB_PD":
			mains = append(mains, *s)
		case "Battery":
			if s.scope != "Device" && battery == nil {
				battery = s
			}
		}
	}
	if len(mains) == 0 && battery == nil {
		return nil
	}

	var status string
	if battery != nil {
		status = battery.status
	}
	discharging := strings.EqualFold(status, "discharging")
	charging := strings.EqualFold(status, "charging")

	onAC := !discharging
	if len(mains) > 0 {
		onAC = false
		for _, m := range mains {
			if m.hasOnline && m.online {
				onAC = true
				break
			}
		}
	}

	var batteryPct *uint8
	var remainingMins *uint32
	if battery != nil {
		if battery.capacity != nil {
			v := *battery.capacity
			batteryPct = &v
		}
		over := func(amount, rate *uint64) *uint32 {
			if amount == nil || rate == nil || *rate == 0 {
				return nil
			}
			hi, lo := bits.Mul64(*amount, 60)
			if hi >= *rate {
				return clampMinutes(uint64(MaxRemainingMins))
			}
			q, _ := bits.Div64(hi, lo, *rate)
			return clampMinutes(q)
		}
		if discharging {
			switch {
			case battery.timeToEmptyS != nil && *battery.timeToEmptyS > 0:
				remainingMins = clampMinutes(*battery.timeToEmptyS / 60)
			default:
				remainingMins = over(battery.energyNow, battery.powerNow)
				if remainingMins == nil {
					remainingMins = over(battery.chargeNow, battery.currentNow)
				}
			}
		} else if charging {
			if battery.timeToFullS != nil && *battery.timeToFullS > 0 {
				remainingMins = clampMinutes(*battery.timeToFullS / 60)
			}
		}
	}

	return &proto.PowerTelemetry{
		OnAC:          onAC,
		BatteryPct:    batteryPct,
		Charging:      charging,
		RemainingMins: remainingMins,
	}
}
