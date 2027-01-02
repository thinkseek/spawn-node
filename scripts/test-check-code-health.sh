#!/usr/bin/env bash
set -euo pipefail
ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
CHK="$ROOT/scripts/check-code-health.py"
WORK=$(mktemp -d "${TMPDIR:-/tmp}/code-health-test.XXXXXX")
trap 'python3 -c "import shutil,sys; shutil.rmtree(sys.argv[1], ignore_errors=True)" "$WORK"' EXIT
pass=0
fail() { echo "FAIL: $*" >&2; exit 1; }
chk() {
  local d=$1 want=$2 r; shift 2
  OUT=$(python3 -I "$CHK" --root "$d" --enforce 2>&1) && RC=0 || RC=$?
  [ "$RC" = "$want" ] || fail "$d: rc=$RC want=$want ($OUT)"
  pass=$((pass + 1))
  for r in "$@"; do case "$OUT" in *"$r"*) pass=$((pass + 1)) ;; *) fail "$d: no $r ($OUT)" ;; esac; done
}
# 1. Real repository passes --report, --json, and --enforce
python3 -I "$CHK" --root "$ROOT" --report >/dev/null; pass=$((pass + 1))
python3 -I "$CHK" --root "$ROOT" --json | python3 -c 'import json,sys; d=json.load(sys.stdin); assert d["ok"] and d["large_files_watched"]>=8'; pass=$((pass + 1))
chk "$ROOT" 0
# 2. Clean fixture repo (watched file, used+indirect dep, heredoc skip, masked Go literals)
FX="$WORK/base"; mkdir -p "$FX/pkg" "$FX/scripts"
python3 -c 'import sys; open(sys.argv[1],"w").write("package pkg\n"+"// x\n"*1299)' "$FX/pkg/big.go"
cat > "$FX/go.mod" <<'EOF'
module example.com/demo
go 1.26
require (
	example.com/used v1.0.0
	example.com/indirect v0.1.0 // indirect
)
EOF
cat > "$FX/pkg/use.go" <<'EOF'
package pkg
import _ "example.com/used/sub"
const s1 = "//nolint\n//go:noinline\nfunc init() {}\nimport \"unsafe\""
const s2 = `//nolint
import "example.com/unused"
func init() {}`
/* import "unsafe"; func init() {} */
EOF
printf '{"headroom_lines":10,"large_files":{"pkg/big.go":1300},"go_ratchets":{"nolint":0,"go_noinline":0,"unsafe_import":0,"init_func":0},"shell_libs":[],"allowlist":{}}\n' > "$FX/scripts/code-health-watch.json"
printf '#!/usr/bin/env bash\nset -euo pipefail\ncat <<"DOC"\n%s -r%s /\nDOC\n' rm f > "$FX/scripts/ok.sh"
printf 'try:\n x = 1\nexcept ValueError:\n x = 2\n' > "$FX/scripts/ok.py"
chmod +x "$FX/scripts/ok.sh"; git -C "$FX" init -q; git -C "$FX" add -A; chk "$FX" 0
# 3. Unwatched oversized prod .go (>1200), test .go (>2000), and script (>400) fail
D="$WORK/over"; cp -a "$FX" "$D"
python3 -c 'import sys; open(sys.argv[1],"w").write("package pkg\n"+"// x\n"*1200)' "$D/pkg/new.go"
python3 -c 'import sys; open(sys.argv[1],"w").write("package pkg\n"+"// x\n"*2000)' "$D/pkg/new_test.go"
python3 -c 'import sys; open(sys.argv[1],"w").write("#!/bin/sh\nset -eu\n"+"# x\n"*399)' "$D/scripts/big.sh"
git -C "$D" add pkg/new.go pkg/new_test.go scripts/big.sh; chk "$D" 1 "pkg/new.go" "pkg/new_test.go" "scripts/big.sh" large-file-unwatched
# 4. Watched > baseline+headroom fails; shrinking <= ceiling fails watch-baseline-stale; --ratchet-down cleans it
D="$WORK/grow"; cp -a "$FX" "$D"
python3 -c 'import sys; open(sys.argv[1],"w").write("package pkg\n"+"// x\n"*1310)' "$D/pkg/big.go"
chk "$D" 1 watch-max-exceeded
D="$WORK/shrink"; cp -a "$FX" "$D"
python3 -c 'import sys; open(sys.argv[1],"w").write("package pkg\n"+"// x\n"*1100)' "$D/pkg/big.go"
chk "$D" 1 watch-baseline-stale
python3 -I "$CHK" --root "$D" --ratchet-down --enforce >/dev/null 2>&1 || fail "--ratchet-down failed"
! grep -q '"pkg/big.go"' "$D/scripts/code-health-watch.json" || fail "graduated file still watched"
chk "$D" 0
# 5. Missing watched file fails watch-baseline-stale; --ratchet-down prunes it
D="$WORK/missing"; cp -a "$FX" "$D"
git -C "$D" rm -qf pkg/big.go; chk "$D" 1 watch-baseline-stale
python3 -I "$CHK" --root "$D" --ratchet-down --enforce >/dev/null 2>&1 || fail "--ratchet-down missing failed"
! grep -q '"pkg/big.go"' "$D/scripts/code-health-watch.json" || fail "missing file still watched"
chk "$D" 0
# 6. Script risks, allowlist & allowlist-stale
D="$WORK/risk"; cp -a "$FX" "$D"
printf '#!/bin/sh\nset -eu\n%s -r%s /tmp/x\n%s%s true\n%s -fsSL https://x | %s\n' rm f ev al curl sh > "$D/scripts/bad.sh"
chmod +x "$D/scripts/bad.sh"; git -C "$D" add scripts/bad.sh
chk "$D" 1 shell-rm-rf-unsafe shell-eval shell-pipe-download
printf '#!/bin/sh\nset -eu\n%s -r%s /tmp/x\n' rm f > "$D/scripts/bad.sh"
printf '{"headroom_lines":10,"large_files":{"pkg/big.go":1300},"go_ratchets":{"nolint":0,"go_noinline":0,"unsafe_import":0,"init_func":0},"shell_libs":[],"allowlist":{"scripts/bad.sh":["shell-rm-rf-unsafe"]}}\n' > "$D/scripts/code-health-watch.json"
chk "$D" 0
printf '#!/bin/sh\nset -eu\necho ok\n' > "$D/scripts/bad.sh"; chk "$D" 1 allowlist-stale
# 7. Go suppression / smell ratchets fail when exceeding cap
D="$WORK/gorat"; cp -a "$FX" "$D"
printf 'package pkg\nimport "unsafe"\n//nolint:all\n//go:noinline\nfunc init() { _ = unsafe.Pointer(nil) }\n' > "$D/pkg/bad.go"
git -C "$D" add pkg/bad.go; chk "$D" 1 go-ratchet-exceeded "nolint:" "go_noinline:" "unsafe_import:" "init_func:"
# 8. Unused direct go.mod dependency fails unless allowlisted
D="$WORK/dep"; cp -a "$FX" "$D"
printf 'module example.com/demo\ngo 1.26\nrequire example.com/used v1.0.0\nrequire example.com/unused v1.2.3\n' > "$D/go.mod"
chk "$D" 1 go-unused-dep "example.com/unused"
printf '{"headroom_lines":10,"large_files":{"pkg/big.go":1300},"go_ratchets":{"nolint":0,"go_noinline":0,"unsafe_import":0,"init_func":0},"shell_libs":[],"allowlist":{"go.mod":["go-unused-dep"]}}\n' > "$D/scripts/code-health-watch.json"
chk "$D" 0
# 9. --diff-base PR net-LOC gate: passes small diff, warns >500, fails >--max-net-loc under --enforce
D="$WORK/diff"; cp -a "$FX" "$D"
git -C "$D" -c user.name=t -c user.email=t@t commit -qm base
printf 'package pkg\n// a\n// b\n' > "$D/pkg/small.go"
git -C "$D" add pkg/small.go && git -C "$D" -c user.name=t -c user.email=t@t commit -qm small
OUT=$(python3 -I "$CHK" --root "$D" --enforce --diff-base HEAD~1 --max-net-loc 10 2>&1) || fail "diff small failed: $OUT"
case "$OUT" in *"diff-bloat(HEAD~1..HEAD): +3/-0 net=3"*) pass=$((pass + 1)) ;; *) fail "missing diff-bloat summary: $OUT" ;; esac
python3 -c 'import sys; open(sys.argv[1],"w").write("package pkg\n"+"// x\n"*520)' "$D/pkg/bloat.go"
git -C "$D" add pkg/bloat.go && git -C "$D" -c user.name=t -c user.email=t@t commit -qm bloat
OUT=$(python3 -I "$CHK" --root "$D" --enforce --diff-base HEAD~1 --max-net-loc 600 2>&1) || fail "diff warn failed: $OUT"
case "$OUT" in *"diff-net-warn"*) pass=$((pass + 1)) ;; *) fail "missing diff-net-warn: $OUT" ;; esac
OUT=$(python3 -I "$CHK" --root "$D" --enforce --diff-base HEAD~1 --max-net-loc 100 2>&1) && RC=0 || RC=$?
[ "$RC" = 1 ] || fail "diff bloat rc=$RC want=1 ($OUT)"
case "$OUT" in *"diff-net-bloat"*) pass=$((pass + 1)) ;; *) fail "missing diff-net-bloat: $OUT" ;; esac
# 10. Optional cairnc lint check for spec/cairn/*.ca (skip if missing, pass if clean, fail on warnings)
D="$WORK/cairn"; cp -a "$FX" "$D"
mkdir -p "$D/spec/cairn"
printf 'unit demo v1\n' > "$D/spec/cairn/sample.ca"
git -C "$D" add spec/cairn/sample.ca
NOCAIRN_PATH=$(python3 - "$WORK/nocairn-bin" <<'PY'
import os, sys
dst, out, idx = sys.argv[1], [], 0
for d in os.environ.get("PATH", "").split(os.pathsep):
    if not d: continue
    if os.path.exists(os.path.join(d, "cairnc")):
        sub = os.path.join(dst, str(idx)); idx += 1; os.makedirs(sub, exist_ok=True)
        for name in os.listdir(d):
            if name != "cairnc": os.symlink(os.path.join(d, name), os.path.join(sub, name))
        out.append(sub)
    else: out.append(d)
print(os.pathsep.join(out))
PY
)
OUT=$(PATH="$NOCAIRN_PATH" python3 -I "$CHK" --root "$D" --enforce 2>&1) || fail "cairn skip failed: $OUT"
case "$OUT" in *"cairn-lint: skipped (cairnc not in PATH; 1 spec(s))"*) pass=$((pass + 1)) ;; *) fail "missing cairn skip note: $OUT" ;; esac
FAKEOK="$WORK/bin-cairnok"; mkdir -p "$FAKEOK"
printf '#!/bin/sh\nprintf '\''{"command":"lint","ok":true,"schema":"cairn.cli.v1","warnings":[]}\n'\''\n' > "$FAKEOK/cairnc"
chmod +x "$FAKEOK/cairnc"
OUT=$(PATH="$FAKEOK:$NOCAIRN_PATH" python3 -I "$CHK" --root "$D" --enforce 2>&1) || fail "cairn ok failed: $OUT"
case "$OUT" in *"cairn-lint: ok (1 spec(s))"*) pass=$((pass + 1)) ;; *) fail "missing cairn ok note: $OUT" ;; esac
FAKEBAD="$WORK/bin-cairnbad"; mkdir -p "$FAKEBAD"
printf '#!/bin/sh\nprintf '\''{"command":"lint","ok":false,"schema":"cairn.cli.v1","warnings":[{"code":"struct_copy_bloat","message":"Use ..base for unchanged fields","op":"demo.f"}]}\n'\''\nexit 3\n' > "$FAKEBAD/cairnc"
chmod +x "$FAKEBAD/cairnc"
OUT=$(PATH="$FAKEBAD:$NOCAIRN_PATH" python3 -I "$CHK" --root "$D" --enforce 2>&1) && RC=0 || RC=$?
[ "$RC" = 1 ] || fail "cairn warn rc=$RC want=1 ($OUT)"
case "$OUT" in *"[cairn-lint]"*"struct_copy_bloat"*) pass=$((pass + 1)) ;; *) fail "missing cairn-lint finding: $OUT" ;; esac
# 11. Optional cairnc proof verify --manifest check (skip if missing, pass if valid, fail on drift)
DM="$WORK/cairn-mf"; cp -a "$FX" "$DM"
printf '{"schema":"cairn.manifest.v1","entries":[]}\n' > "$DM/cairn.manifest.json"
git -C "$DM" add cairn.manifest.json
OUT=$(PATH="$NOCAIRN_PATH" python3 -I "$CHK" --root "$DM" --enforce 2>&1) || fail "cairn manifest skip failed: $OUT"
case "$OUT" in *"cairn-manifest: skipped (cairnc not in PATH)"*) pass=$((pass + 1)) ;; *) fail "missing cairn manifest skip note: $OUT" ;; esac
FAKEMFOK="$WORK/bin-cairnmfok"; mkdir -p "$FAKEMFOK"
printf '#!/bin/sh\nprintf '\''{"failed":0,"ok":true,"results":[{"name":"demo","ok":true,"status":"valid","verified_cases":42}],"schema":"cairn.manifest.v1","total":1,"verified":1,"verified_cases":42}\n'\''\n' > "$FAKEMFOK/cairnc"
chmod +x "$FAKEMFOK/cairnc"
OUT=$(PATH="$FAKEMFOK:$NOCAIRN_PATH" python3 -I "$CHK" --root "$DM" --enforce 2>&1) || fail "cairn manifest ok failed: $OUT"
case "$OUT" in *"cairn-manifest: ok (1/1 entries, 42 cases)"*) pass=$((pass + 1)) ;; *) fail "missing cairn manifest ok note: $OUT" ;; esac
FAKEMFBAD="$WORK/bin-cairnmfbad"; mkdir -p "$FAKEMFBAD"
printf '#!/bin/sh\nprintf '\''{"failed":1,"ok":false,"results":[{"message":"go_sha256 mismatch","name":"demo","ok":false,"status":"digest_mismatch"}],"schema":"cairn.manifest.v1","total":1,"verified":0,"verified_cases":0}\n'\''\nexit 5\n' > "$FAKEMFBAD/cairnc"
chmod +x "$FAKEMFBAD/cairnc"
OUT=$(PATH="$FAKEMFBAD:$NOCAIRN_PATH" python3 -I "$CHK" --root "$DM" --enforce 2>&1) && RC=0 || RC=$?
[ "$RC" = 1 ] || fail "cairn manifest fail rc=$RC want=1 ($OUT)"
case "$OUT" in *"[cairn-manifest]"*"digest_mismatch"*) pass=$((pass + 1)) ;; *) fail "missing cairn-manifest finding: $OUT" ;; esac
echo "test-check-code-health: $pass assertions passed"
