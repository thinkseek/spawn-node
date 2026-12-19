package agentexec

import "testing"

func TestResolveEngineHomeDefaultFallbackAndStrictPin(t *testing.T) {
	homes := map[string]string{
		"agy:t3-b": "/homes/b",
		"agy:t3-a": "/homes/a",
		"claude":   "/homes/claude",
	}

	// Empty profile falls back deterministically to the first sorted profile home.
	key, home, _ := resolveEngineHome(homes, nil, "agy", "")
	if key != "agy:t3-a" || home != "/homes/a" {
		t.Fatalf("default fallback got (%q, %q), want (agy:t3-a, /homes/a)", key, home)
	}

	// Named profile pins strictly.
	key, home, _ = resolveEngineHome(homes, nil, "agy", "t3-b")
	if key != "agy:t3-b" || home != "/homes/b" {
		t.Fatalf("named pin got (%q, %q), want (agy:t3-b, /homes/b)", key, home)
	}

	// Missing named profile fails closed (never falls back to another profile).
	key, home, _ = resolveEngineHome(homes, nil, "agy", "missing")
	if key != "agy:missing" || home != "" {
		t.Fatalf("missing named profile must fail closed, got (%q, %q)", key, home)
	}

	// Explicit default engine key wins over profile keys.
	key, home, _ = resolveEngineHome(homes, nil, "claude", "")
	if key != "claude" || home != "/homes/claude" {
		t.Fatalf("explicit default got (%q, %q), want (claude, /homes/claude)", key, home)
	}
}
