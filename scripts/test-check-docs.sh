#!/usr/bin/env bash
# Self-tests for scripts/check-docs.py.
#
# Builds small Markdown fixtures in a scratch directory and asserts that
# the checker accepts a healthy tree and rejects broken links, broken
# anchors, bilingual heading drift, unclosed fences, repo-escaping
# links, unscanned on-demand .md anchors, duplicate-slug collisions and
# duplicate-slug collisions, invalid/non-strict registry JSON, AGENTS.md
# SSOT references, and source-to-README config/RPC parity. Every fixture
# lives under a mktemp directory that is removed on exit.
#
# Run:  bash scripts/test-check-docs.sh
# Override the interpreter with: PYTHON=python3.11 bash scripts/test-check-docs.sh
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CHECKER="$SCRIPT_DIR/check-docs.py"
PYTHON_BIN="${PYTHON:-python3}"

WORK="$(mktemp -d "${TMPDIR:-/tmp}/check-docs-test.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

TESTS_RUN=0
TESTS_FAILED=0
LAST_OUTPUT="$WORK/last-output.log"

# make_happy <dir> — write a known-good bilingual documentation tree.
make_happy() {
  local dir="$1"
  mkdir -p "$dir/docs/feature-map"

  cat > "$dir/README.md" <<'EOF'
# Demo Repo

English · [简体中文](./README.zh-CN.md)

## Overview

See the [guide](docs/guide.md), the [CJK section](#快速开始-hello) and the
[registry](docs/feature-map/registry.json). External targets are ignored:
[website](https://example.com/docs), [mail](mailto:ops@example.com) and
[deep link](spawn://connect?url=https%3A%2F%2Fexample.com).

Some prose with an inline code span that must not be checked:
`[ghost-link](inside-code.md)`.

```bash
# A hash comment inside a fence is NOT a heading.
[ghost-fence-link](inside-fence.md)
python3 scripts/check-docs.py
```

### 快速开始 Hello

CJK + space + punctuation slugifies to `快速开始-hello`.
EOF

  cat > "$dir/README.zh-CN.md" <<'EOF'
# Demo Repo

[English](./README.md) · 简体中文

## 概述

完整说明见[指南](docs/guide.md)。

### 快速开始 Hello

代码 span 中的 `[幽灵链接](inside-code.md)` 与代码块中的
`[幽灵围栏链接](inside-fence.md)` 都不应被检查。
EOF

  cat > "$dir/docs/guide.md" <<'EOF'
# Guide

Back to the [English README](../README.md) and its
[CJK anchor](../README.md#快速开始-hello). The [docs directory](../docs/)
is a directory link.

## Details

A relative link to the [registry](feature-map/registry.json) lives here too.
EOF

  cat > "$dir/docs/feature-map/registry.json" <<'EOF'
{
  "schema_version": 1,
  "version": "test",
  "capabilities": []
}
EOF
}

# run_check <dir> — run the checker; sets RC and writes output to LAST_OUTPUT.
run_check() {
  local dir="$1"
  set +e
  "$PYTHON_BIN" -I "$CHECKER" "$dir" >"$LAST_OUTPUT" 2>&1
  RC=$?
  set -e
}

# assert_case <name> <expected_rc> <grep_pattern> — evaluate the last run.
assert_case() {
  local name="$1"
  local expected_rc="$2"
  local pattern="$3"
  TESTS_RUN=$((TESTS_RUN + 1))
  local ok=1
  if [ "$RC" -ne "$expected_rc" ]; then
    echo "  FAIL: $name — expected rc=$expected_rc, got rc=$RC"
    ok=0
  fi
  if [ -n "$pattern" ] && ! grep -Eq "$pattern" "$LAST_OUTPUT"; then
    echo "  FAIL: $name — output did not match /$pattern/"
    sed -n '1,40p' "$LAST_OUTPUT" | sed 's/^/    | /'
    ok=0
  fi
  if [ "$ok" -eq 1 ]; then
    echo "  PASS: $name"
  else
    TESTS_FAILED=$((TESTS_FAILED + 1))
  fi
}

echo "test-check-docs: checker=$CHECKER python=$("$PYTHON_BIN" --version 2>&1)"

# 1. Happy path: all links/anchors resolve, parity holds, JSON valid.
HAPPY="$WORK/happy"
make_happy "$HAPPY"
run_check "$HAPPY"
assert_case "happy path (links, CJK anchors, parity, registry)" 0 'check-docs: OK'
if grep -q 'heading level sequences match' "$LAST_OUTPUT"; then
  echo "  PASS: happy path reports heading parity"
else
  echo "  FAIL: happy path missing parity line"
  TESTS_FAILED=$((TESTS_FAILED + 1))
fi
TESTS_RUN=$((TESTS_RUN + 1))

# 2. Broken relative link must fail and name the target.
CASE_DIR="$WORK/broken-link"
make_happy "$CASE_DIR"
printf '\n[Broken link](does-not-exist.md)\n' >> "$CASE_DIR/README.md"
run_check "$CASE_DIR"
assert_case "broken relative link rejected" 1 'broken relative link.*does-not-exist\.md'

# 3. Broken in-page anchor must fail and name the slug.
CASE_DIR="$WORK/broken-anchor"
make_happy "$CASE_DIR"
printf '\n[Bad anchor](#no-such-heading-xyz)\n' >> "$CASE_DIR/README.md"
run_check "$CASE_DIR"
assert_case "broken in-page anchor rejected" 1 'broken anchor #no-such-heading-xyz'

# 4. Cross-file anchor that does not exist in the target must fail.
CASE_DIR="$WORK/broken-cross-anchor"
make_happy "$CASE_DIR"
printf '\n[Bad cross anchor](../README.md#missing-slug-abc)\n' >> "$CASE_DIR/docs/guide.md"
run_check "$CASE_DIR"
assert_case "broken cross-file anchor rejected" 1 'broken anchor #missing-slug-abc in README\.md'

# 5a. Heading count drift (extra heading in English only) must fail parity.
CASE_DIR="$WORK/heading-count"
make_happy "$CASE_DIR"
printf '\n## Extra Unmatched Section\n' >> "$CASE_DIR/README.md"
run_check "$CASE_DIR"
assert_case "heading count mismatch rejected" 1 'heading structure mismatch'

# 5b. Heading level drift (deeper heading appended in English only) must fail.
CASE_DIR="$WORK/heading-level"
make_happy "$CASE_DIR"
printf '\n#### Deep Extra Heading\n' >> "$CASE_DIR/README.md"
run_check "$CASE_DIR"
assert_case "heading level sequence mismatch rejected" 1 'heading structure mismatch'

# 6. Invalid registry JSON must fail.
CASE_DIR="$WORK/bad-registry"
make_happy "$CASE_DIR"
printf '{ this is not valid json\n' > "$CASE_DIR/docs/feature-map/registry.json"
run_check "$CASE_DIR"
assert_case "invalid registry JSON rejected" 1 'registry\.json: invalid JSON'

# 7. Minimal tree without docs/ or registry must pass gracefully.
CASE_DIR="$WORK/minimal"
mkdir -p "$CASE_DIR"
cat > "$CASE_DIR/README.md" <<'EOF'
# Minimal

## One

Body with [zh](./README.zh-CN.md).
EOF
cat > "$CASE_DIR/README.zh-CN.md" <<'EOF'
# Minimal

## 一

正文。
EOF
run_check "$CASE_DIR"
assert_case "missing docs/ and registry skipped gracefully" 0 'check-docs: OK'

# 8. Fenced/inline code decoys in a deliberately broken tree are ignored,
#    while a real link outside code still fails.
CASE_DIR="$WORK/code-skip"
make_happy "$CASE_DIR"
printf '\n[Real broken](real-missing.md)\n' >> "$CASE_DIR/README.md"
run_check "$CASE_DIR"
if [ "$RC" -ne 0 ] && grep -q 'real-missing\.md' "$LAST_OUTPUT" \
   && ! grep -q 'inside-code\.md' "$LAST_OUTPUT" \
   && ! grep -q 'inside-fence\.md' "$LAST_OUTPUT"; then
  echo "  PASS: code-span/fence links skipped, real broken link reported"
else
  echo "  FAIL: code skipping behaved incorrectly (rc=$RC)"
  sed -n '1,40p' "$LAST_OUTPUT" | sed 's/^/    | /'
  TESTS_FAILED=$((TESTS_FAILED + 1))
fi
TESTS_RUN=$((TESTS_RUN + 1))

# 9a. P1 GFM slugging: punctuation is removed but EACH space becomes '-',
#     so "Build & test" -> "build--test" and the double-hyphen anchor works.
CASE_DIR="$WORK/slug-double-dash-ok"
mkdir -p "$CASE_DIR"
cat > "$CASE_DIR/README.md" <<'EOF'
# Slug Dash

## Build & test

See the [build section](#build--test).

## Security & isolation

See the [security section](#security--isolation).
EOF
run_check "$CASE_DIR"
assert_case "punctuation-adjacent spaces -> double hyphen (#build--test ok)" 0 'check-docs: OK'

# 9b. The collapsed single-hyphen slug must NOT match "Build & test".
CASE_DIR="$WORK/slug-single-dash-bad"
mkdir -p "$CASE_DIR"
cat > "$CASE_DIR/README.md" <<'EOF'
# Slug Dash

## Build & test

The single-hyphen anchor [build-test](#build-test) must be rejected.
EOF
run_check "$CASE_DIR"
assert_case "single-hyphen #build-test rejected for 'Build & test'" 1 'broken anchor #build-test'

# 10a. An unclosed fenced block at EOF must fail explicitly.
CASE_DIR="$WORK/unclosed-fence"
mkdir -p "$CASE_DIR"
cat > "$CASE_DIR/README.md" <<'EOF'
# Unclosed Fence

Prose before the fence.

```bash
echo "this fence is never closed"
[ghost-link](inside-unclosed.md)

## Heading Inside Fence

The rest of the file is fence content.
EOF
run_check "$CASE_DIR"
assert_case "unclosed fenced code block fails closed" 1 'unclosed fenced code block'

# 10b. An unclosed indented fence inside a list item is detected too.
CASE_DIR="$WORK/unclosed-indented-fence"
mkdir -p "$CASE_DIR"
cat > "$CASE_DIR/README.md" <<'EOF'
# Unclosed Indented Fence

- List item introducing a fence:

  ```python
  print("indented fence never closes")
  [ghost](indented-ghost.md)
EOF
run_check "$CASE_DIR"
assert_case "unclosed indented list-item fence fails closed" 1 'unclosed fenced code block'

# 10c. A balanced indented fence is accepted and its decoys are skipped.
CASE_DIR="$WORK/closed-indented-fence"
mkdir -p "$CASE_DIR"
cat > "$CASE_DIR/README.md" <<'EOF'
# Closed Indented Fence

- List item with a balanced indented fence:

  ```bash
  [ghost-indented](inside-indented.md)
  echo ok
  ```

[Self link](./README.md) is a real link.
EOF
run_check "$CASE_DIR"
assert_case "balanced indented fence parsed and accepted" 0 'check-docs: OK'

# 11a. A relative link escaping the repo root fails even when the target
#      exists on disk outside the root.
CASE_DIR="$WORK/escape-parent"
mkdir -p "$CASE_DIR/root"
printf 'outside secret\n' > "$CASE_DIR/secret.md"
cat > "$CASE_DIR/root/README.md" <<'EOF'
# Escape Parent

[secret outside](../secret.md)
EOF
run_check "$CASE_DIR/root"
assert_case "repo-escaping ../ link rejected despite existing target" 1 'escapes repository root.*\.\./secret\.md'

# 11b. An absolute host path resolving outside the root is rejected.
CASE_DIR="$WORK/escape-absolute"
mkdir -p "$CASE_DIR"
cat > "$CASE_DIR/README.md" <<'EOF'
# Escape Absolute

[hostname](/etc/hostname)
EOF
run_check "$CASE_DIR"
assert_case "absolute /etc/hostname link rejected as repo escape" 1 'escapes repository root.*etc/hostname'

# 12a. Anchors in unscanned local .md files (root CONTRIB.md and a
#      subdirectory file) are parsed on demand and resolve.
CASE_DIR="$WORK/unscanned-md-ok"
mkdir -p "$CASE_DIR/sub"
cat > "$CASE_DIR/README.md" <<'EOF'
# Unscanned Targets

[contrib](CONTRIB.md#contributing)
[other](sub/OTHER.md#other-section)
EOF
cat > "$CASE_DIR/CONTRIB.md" <<'EOF'
# Contributing Guide

## Contributing

How to contribute.
EOF
cat > "$CASE_DIR/sub/OTHER.md" <<'EOF'
# Other Doc

## Other Section

Body.
EOF
run_check "$CASE_DIR"
assert_case "anchors into unscanned CONTRIB.md/sub .md checked on demand (ok)" 0 'check-docs: OK'

# 12b. Bad anchors into those same unscanned files are reported per target.
CASE_DIR="$WORK/unscanned-md-bad"
mkdir -p "$CASE_DIR/sub"
cat > "$CASE_DIR/README.md" <<'EOF'
# Unscanned Targets Bad

[contrib bad](CONTRIB.md#no-such-slug)
[other bad](sub/OTHER.md#nope)
EOF
cat > "$CASE_DIR/CONTRIB.md" <<'EOF'
# Contributing Guide

## Contributing

Body.
EOF
cat > "$CASE_DIR/sub/OTHER.md" <<'EOF'
# Other Doc

## Other Section

Body.
EOF
run_check "$CASE_DIR"
if [ "$RC" -eq 1 ] && grep -q 'broken anchor #no-such-slug in CONTRIB\.md' "$LAST_OUTPUT" \
   && grep -q 'broken anchor #nope in sub/OTHER\.md' "$LAST_OUTPUT"; then
  echo "  PASS: bad anchors into unscanned .md files reported with target paths"
else
  echo "  FAIL: unscanned-md anchor checking behaved incorrectly (rc=$RC)"
  sed -n '1,40p' "$LAST_OUTPUT" | sed 's/^/    | /'
  TESTS_FAILED=$((TESTS_FAILED + 1))
fi
TESTS_RUN=$((TESTS_RUN + 1))

# 13a. Duplicate-heading collision follows GitHub's generated-anchor set:
#      Foo, Foo, Foo-1 -> foo, foo-1, foo-1-1 (all three links resolve).
CASE_DIR="$WORK/dup-slugs"
mkdir -p "$CASE_DIR"
cat > "$CASE_DIR/README.md" <<'EOF'
# Dup Slugs

## Foo

[one](#foo)

## Foo

[two](#foo-1)

## Foo-1

[three](#foo-1-1)
EOF
run_check "$CASE_DIR"
assert_case "Foo/Foo/Foo-1 -> foo/foo-1/foo-1-1 collision slugs all resolve" 0 'check-docs: OK'

# 13b. A suffix that no heading generates is still a broken anchor.
printf '\n[four](#foo-1-2)\n' >> "$CASE_DIR/README.md"
run_check "$CASE_DIR"
assert_case "nonexistent collision suffix #foo-1-2 rejected" 1 'broken anchor #foo-1-2'

# 14a. A non-object top-level registry value is rejected.
CASE_DIR="$WORK/registry-nonobject"
make_happy "$CASE_DIR"
printf '[1, 2, 3]\n' > "$CASE_DIR/docs/feature-map/registry.json"
run_check "$CASE_DIR"
assert_case "non-object registry.json rejected" 1 'top-level JSON value must be an object'

# 14b. Non-standard NaN constants are rejected by strict JSON parsing.
CASE_DIR="$WORK/registry-nan"
make_happy "$CASE_DIR"
printf '{"version": NaN, "capabilities": []}\n' > "$CASE_DIR/docs/feature-map/registry.json"
run_check "$CASE_DIR"
assert_case "NaN registry.json constant rejected" 1 'registry\.json: invalid JSON.*NaN'

# 14c. Duplicate object keys in registry.json are rejected.
CASE_DIR="$WORK/registry-dup-keys"
make_happy "$CASE_DIR"
printf '{"version": "a", "version": "b"}\n' > "$CASE_DIR/docs/feature-map/registry.json"
run_check "$CASE_DIR"
assert_case "duplicate registry.json object keys rejected" 1 'duplicate object key .version.'

# Helper to build a source-backed repo fixture exercising AGENTS.md + config/RPC parity.
make_source_parity() {
  local dir="$1"
  mkdir -p "$dir/internal/daemon" "$dir/agentobs"
  printf 'module example.com/demo\n\ngo 1.26\n' > "$dir/go.mod"
  cat > "$dir/AGENTS.md" <<'EOF'
# AGENTS

Canonical manual: [SPAWN-MANUAL.tree.md](https://github.com/thinkseek/spawn/blob/main/docs/SPAWN-MANUAL.tree.md).
See [README](./README.md).
EOF
  cat > "$dir/internal/daemon/config.go" <<'EOF'
package daemon

type Config struct {
	HerdrSocket       string              `json:"herdr_socket,omitempty"`
	KeepRoutes        map[string]string   `json:"keep_routes,omitempty"`
	AgentEngineModels map[string][]string `json:"agent_engine_models,omitempty"`
	Guardian          *struct {
		NestedIgnored bool `json:"nested_ignored"`
	} `json:"guardian,omitempty"`
	unexported string
}
EOF
  cat > "$dir/agentobs/bridge.go" <<'EOF'
package agentobs

const ensureMethod = "guardian.ensure"
EOF
  cat > "$dir/README.md" <<'EOF'
# Demo

## Config

Keys: `herdr_socket`, `keep_routes`, `agent_engine_models`, `guardian`, and RPC `guardian.ensure`.
EOF
  cat > "$dir/README.zh-CN.md" <<'EOF'
# Demo

## 配置

字段：`herdr_socket`、`keep_routes`、`agent_engine_models`、`guardian`，以及 RPC `guardian.ensure`。
EOF
}

# 15a. Source-backed repo with AGENTS.md + all Config keys + guardian.ensure passes.
CASE_DIR="$WORK/source-parity-ok"
make_source_parity "$CASE_DIR"
run_check "$CASE_DIR"
assert_case "AGENTS.md + source config/RPC parity passes (nested fields ignored)" 0 'source parity OK \(5 config/RPC token\(s\)'

# 15b. Missing AGENTS.md in a repo tree fails closed.
CASE_DIR="$WORK/agents-missing"
make_source_parity "$CASE_DIR"
rm -f "$CASE_DIR/AGENTS.md"
run_check "$CASE_DIR"
assert_case "missing AGENTS.md in repo tree rejected" 1 'AGENTS\.md: missing at repository root'

# 15c. AGENTS.md without SPAWN-MANUAL.tree.md reference fails closed.
CASE_DIR="$WORK/agents-no-ssot"
make_source_parity "$CASE_DIR"
printf '# AGENTS\n\nNo manual pointer here.\n' > "$CASE_DIR/AGENTS.md"
run_check "$CASE_DIR"
assert_case "AGENTS.md missing SPAWN-MANUAL.tree.md rejected" 1 'AGENTS\.md: missing cross-repo design SSOT reference'

# 15d. Missing config key in README.zh-CN.md fails parity.
CASE_DIR="$WORK/config-key-drift-zh"
make_source_parity "$CASE_DIR"
cat > "$CASE_DIR/README.zh-CN.md" <<'EOF'
# Demo

## 配置

字段：`herdr_socket`、`agent_engine_models`、`guardian`，以及 RPC `guardian.ensure`。
EOF
run_check "$CASE_DIR"
assert_case "missing keep_routes in README.zh-CN.md rejected" 1 'README\.zh-CN\.md: missing documented config/RPC key\(s\): keep_routes'

# 15e. Missing guardian.ensure in README.md fails parity.
CASE_DIR="$WORK/rpc-drift-en"
make_source_parity "$CASE_DIR"
cat > "$CASE_DIR/README.md" <<'EOF'
# Demo

## Config

Keys: `herdr_socket`, `keep_routes`, `agent_engine_models`, `guardian`.
EOF
run_check "$CASE_DIR"
assert_case "missing guardian.ensure in README.md rejected" 1 'README\.md: missing documented config/RPC key\(s\): guardian\.ensure'

# 15f. Broken relative link inside AGENTS.md is caught.
CASE_DIR="$WORK/agents-broken-link"
make_source_parity "$CASE_DIR"
printf '\nSee [missing](no-such-file.md).\n' >> "$CASE_DIR/AGENTS.md"
run_check "$CASE_DIR"
assert_case "broken relative link in AGENTS.md rejected" 1 'AGENTS\.md:.*broken relative link.*no-such-file\.md'

echo "test-check-docs: $((TESTS_RUN - TESTS_FAILED))/$TESTS_RUN checks passed"
if [ "$TESTS_FAILED" -ne 0 ]; then
  echo "test-check-docs: FAIL" >&2
  exit 1
fi
echo "test-check-docs: OK"
