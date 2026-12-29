package daemon

import (
	"context"
	"fmt"
	"slices"
	"testing"
)

// Audit 108 P2-2: localQuota and usageCollector closures read the live n.cfg
// under reloadMu, so SIGHUP reloads of agent_engines/agent_engine_homes take
// effect.
func TestReloadLiveConfigClosuresAudit108(t *testing.T) {
	bin1 := makePortableEngineScript(t, "agy")
	bin2 := makePortableEngineScript(t, "agy")
	h1, h2 := t.TempDir(), t.TempDir()
	hs := `"herdr_socket":"` + noHerdr(t.TempDir()) + `",`
	cfg := func(bin, home, usage string) string {
		return fmt.Sprintf(`{%s"sandbox":"direct-unsafe","holds":{"pg":"16"},"agent_engines":{"agy":%q},"agent_engine_homes":{"claude":%q},"usage_scan_homes":[%q]}`,
			hs, bin, home, usage)
	}
	n, d, path := reloadNode(t, cfg(bin1, h1, "/tmp/usage-a"))
	if d.localQuota == nil || d.usageCollector == nil {
		t.Fatalf("closures not wired: localQuota=%v usageCollector=%v", d.localQuota, d.usageCollector)
	}
	if bin, _ := d.localQuota.sources(); bin != bin1 {
		t.Fatalf("boot localQuota agy = %q, want %q", bin, bin1)
	}
	if !slices.Contains(d.usageCollector.excludeRoots(), h1) {
		t.Fatalf("boot exclude roots lack %s: %v", h1, d.usageCollector.excludeRoots())
	}
	if got := d.usageCollector.scanHomes(); !slices.Equal(got, []string{"/tmp/usage-a"}) {
		t.Fatalf("boot scan homes = %v", got)
	}
	writeConfig(t, path, cfg(bin2, h2, "/tmp/usage-a"))
	if res := d.Reload(context.Background(), path); res.Event != EventReloaded {
		t.Fatalf("reload = %+v", res)
	}
	if bin, homes := d.localQuota.sources(); bin != bin2 || homes["claude"] != h2 {
		t.Fatalf("reloaded localQuota sources = (%q, %v), want (%q, %s)", bin, homes, bin2, h2)
	}
	roots := d.usageCollector.excludeRoots()
	if slices.Contains(roots, h1) {
		t.Fatalf("exclude roots retain stale boot home %s: %v", h1, roots)
	}
	if !slices.Contains(roots, h2) {
		t.Fatalf("exclude roots lack reloaded home %s: %v", h2, roots)
	}
	// UsageScanHomes is read from n.cfg too: a live swap is observed.
	n.stop()
	cfg2 := *d.Config()
	cfg2.UsageScanHomes = []string{"/tmp/usage-b"}
	d.reloadMu.Lock()
	d.cfg = &cfg2
	d.reloadMu.Unlock()
	if got := d.usageCollector.scanHomes(); !slices.Equal(got, []string{"/tmp/usage-b"}) {
		t.Fatalf("live scan homes = %v, want [/tmp/usage-b]", got)
	}
}
