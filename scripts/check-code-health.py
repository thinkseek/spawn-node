#!/usr/bin/env python3
"""Code-health watch, script risk hygiene, Go ratchets, go.mod dep gate, and optional cairnc lint/manifest proof verify (stdlib only)."""
from __future__ import annotations
import argparse, ast, json, os, re, shutil, subprocess, sys
from pathlib import Path

STALE_SHRINK = 200
DIFF_SKIP = re.compile(r"(?:^|/)(?:go\.sum|pnpm-lock\.yaml|package-lock\.json|yarn\.lock|Cargo\.lock)$|\.snap$")
PRUNE_DIRS = {".git", "dist", "vendor", ".venv", "__pycache__", ".cache", "node_modules"}
GO_SIGNALS = ("nolint", "go_noinline", "unsafe_import", "init_func")
HEREDOC_RE = re.compile(r"(?<!<)<<(-?)\s*\\?([\"']?)([A-Za-z_][A-Za-z0-9_-]*)\2(?=\s|$|[;&|)])")
STRICT_RE = re.compile(r"(?:^|[;&|(\s])set\s+(?:-[a-zA-Z]*[eu][a-zA-Z]*|-o\s+(?:errexit|nounset))\b")
GO_TOK = re.compile(r'//[^\n]*|/\*.*?\*/|`[^`]*`|"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\'', re.S)
GO_IMP = re.compile(r"\bimport\s*(?:\([^)]*\)|(?:[A-Za-z_.]\w*\s+)?)", re.S)
GO_STR = re.compile(r'"([^"\n]+)"|`([^`]+)`')
SHELL_RULES = (
    ("shell-rm-rf-unsafe", re.compile(r"\brm\s+(?:-[a-zA-Z]*r[a-zA-Z]*f|-[a-zA-Z]*f[a-zA-Z]*r|-r\s+-f|-f\s+-r)\b")),
    ("shell-eval", re.compile(r"(?:^|[;&|(\s])eval\s+")),
    ("shell-pipe-download", re.compile(r"\b(?:curl|wget)\b[^|;\n]*\|\s*(?:sudo\s+)?(?:ba|da|z|k)?sh\b")),
    ("shell-xtrace-on", re.compile(r"(?:^|[;&|(\s])set\s+(?:-[a-zA-Z]*x[a-zA-Z]*|-o\s+xtrace)\b")),
    ("shell-caddy-reload", re.compile(r"\bsystemctl\s+reload\s+caddy\b")),
    ("shell-world-writable", re.compile(r"\bchmod\s+(?:-[A-Za-z]+\s+|--\s+)*0?(?:777|666)\b")),
)

def ceiling(p: str) -> int | None:
    if p.endswith(".go"): return 2000 if p.endswith("_test.go") else 1200
    return 400 if p.startswith(("scripts/", "deploy/")) and p.endswith((".sh", ".py")) else None
def shell_lines(src: str) -> list[tuple[int, str, str]]:
    out, delim, tabs = [], None, False
    for ln, raw in enumerate(src.splitlines(), 1):
        if delim is not None:
            if (raw.lstrip("\t") if tabs else raw) == delim: delim = None
            continue
        code = re.sub(r"(?:^|[\s;|&])#.*", "", raw)
        if (m := HEREDOC_RE.search(code)) and not re.search(r"\(\([^)]*<<", code): tabs, delim = (m.group(1) == "-"), m.group(3)
        out.append((ln, raw, code))
    return out

def scan_go(src: str) -> tuple[dict[str, int], set[str]]:
    counts, code_p, nocom_p, i = dict.fromkeys(GO_SIGNALS, 0), [], [], 0
    for m in GO_TOK.finditer(src):
        seg, tok = src[i:m.start()], m.group(0)
        code_p.append(seg); nocom_p.append(seg)
        if tok.startswith(("//", "/*")):
            b = re.sub(r"[^\n]", " ", tok); code_p.append(b); nocom_p.append(b)
            if tok.startswith("//"):
                counts["nolint"] += bool(re.match(r"//\s*nolint\b", tok))
                counts["go_noinline"] += bool(re.match(r"//go:noinline\b", tok))
        else: code_p.append(re.sub(r"[^\n]", "\x00", tok)); nocom_p.append(tok)
        i = m.end()
    code, nocom, imports = "".join(code_p) + src[i:], "".join(nocom_p) + src[i:], set()
    for m in GO_IMP.finditer(code):
        if "(" in m.group(0): imports.update(a or b for a, b in GO_STR.findall(nocom[m.start():m.end()]))
        elif sm := GO_STR.match(nocom, m.end()): imports.add(sm.group(1) or sm.group(2))
    counts["unsafe_import"], counts["init_func"] = int("unsafe" in imports), len(re.findall(r"(?m)^\s*func\s+init\s*\(", code))
    return counts, imports
def gomod_direct_deps(path: Path) -> list[tuple[int, str]]:
    deps, in_req = [], False
    for ln, raw in enumerate(path.read_text("utf-8", "replace").splitlines(), 1):
        indirect, line = bool(re.search(r"//\s*indirect\b", raw)), raw.split("//", 1)[0].strip()
        if not line: continue
        if in_req:
            if line == ")": in_req = False
            elif len(toks := line.split()) >= 2 and not indirect: deps.append((ln, toks[0].strip('"')))
        elif re.match(r"^require\s*\($", line): in_req = True
        elif (m := re.match(r"^require\s+\(?\s*([^\s()]+)\s+([^\s()]+)", line)) and not indirect: deps.append((ln, m.group(1).strip('"')))
    return deps
def _list_files(root: Path) -> list[str]:
    if (root / ".git").exists():
        return [p for p in subprocess.check_output(["git", "-C", str(root), "ls-files", "-z"]).decode("utf-8", "replace").split("\0") if p]
    out = []
    for d, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = sorted(x for x in dirs if x not in PRUNE_DIRS and not os.path.islink(os.path.join(d, x)))
        out += [Path(d, f).relative_to(root).as_posix() for f in sorted(files) if not os.path.islink(os.path.join(d, f))]
    return out
def diff_bloat(root: Path, ref: str) -> tuple[int, int, int]:
    out = subprocess.check_output(["git", "-C", str(root), "diff", "--numstat", f"{ref}...HEAD"]).decode("utf-8", "replace")
    add = rem = 0
    for line in out.splitlines():
        parts = line.split("\t", 2)
        if len(parts) == 3 and parts[0] != "-" and parts[1] != "-" and not DIFF_SKIP.search(parts[2].rstrip("}")):
            add += int(parts[0]); rem += int(parts[1])
    return add, rem, add - rem
def cairn_lint(root: Path, ca_files: list[str]) -> tuple[dict, list[tuple[str, str]]]:
    if not ca_files: return {"status": "none", "files": 0, "warnings": 0}, []
    cairnc = shutil.which("cairnc")
    if cairnc is None: return {"status": "skipped", "files": len(ca_files), "warnings": 0, "reason": "cairnc not in PATH"}, []
    issues: list[tuple[str, str]] = []
    mf = root / "cairn.manifest.json"
    jobs = [(p, [cairnc, "lint", str(root / p), "--json"]) for p in ca_files]
    if mf.is_file():
        jobs = [("cairn.manifest.json", [cairnc, "lint", "--manifest", str(mf), "--require-total-rules", "--json"])]
    for p, cmd in jobs:
        cp = subprocess.run(cmd, capture_output=True, text=True, check=False)
        try: data = json.loads(cp.stdout) if cp.stdout.strip() else None
        except json.JSONDecodeError: data = None
        if isinstance(data, dict):
            ws = data.get("warnings")
            if isinstance(ws, list) and ws:
                for w in ws:
                    if isinstance(w, dict):
                        op, code, msg = w.get("op", ""), w.get("code", "warning"), w.get("message", "")
                        issues.append((p, f"{op}: {code}: {msg}" if op else f"{code}: {msg}"))
                    else: issues.append((p, str(w)))
            elif cp.returncode != 0 or not data.get("ok", False):
                msg = data.get("message") or data.get("error") or cp.stderr.strip() or f"exit {cp.returncode}"
                issues.append((p, str(msg)[:160]))
        elif cp.returncode != 0:
            issues.append((p, (cp.stderr or cp.stdout or f"exit {cp.returncode}").strip()[:160]))
        else:
            issues.append((p, "unexpected non-JSON output from cairnc lint"))
    return {"status": "failed" if issues else "ok", "files": len(ca_files), "warnings": len(issues)}, issues
def cairn_manifest(root: Path) -> tuple[dict, list[tuple[str, str]]]:
    mf = root / "cairn.manifest.json"
    if not mf.is_file(): return {"status": "none", "entries": 0, "verified": 0, "verified_cases": 0}, []
    cairnc = shutil.which("cairnc")
    if cairnc is None: return {"status": "skipped", "entries": 0, "verified": 0, "verified_cases": 0, "reason": "cairnc not in PATH"}, []
    cp = subprocess.run([cairnc, "proof", "verify", "--manifest", str(mf), "--strict-targets", "--json"], capture_output=True, text=True, check=False)
    try: data = json.loads(cp.stdout) if cp.stdout.strip() else None
    except json.JSONDecodeError: data = None
    issues: list[tuple[str, str]] = []
    total = verified = cases = 0
    if isinstance(data, dict):
        rs = data.get("results")
        if isinstance(rs, list):
            for r in rs:
                if isinstance(r, dict) and not r.get("ok", False):
                    name, st, msg = r.get("name", "?"), r.get("status", "failed"), r.get("message", "")
                    issues.append(("cairn.manifest.json", f"{name}: {st}: {msg}" if msg else f"{name}: {st}"))
        total = data.get("total", len(rs) if isinstance(rs, list) else 0)
        verified, cases = data.get("verified", 0), data.get("verified_cases", 0)
        if not issues and (cp.returncode != 0 or not data.get("ok", False)):
            msg = data.get("message") or data.get("error") or cp.stderr.strip() or f"exit {cp.returncode}"
            issues.append(("cairn.manifest.json", str(msg)[:160]))
    elif cp.returncode != 0:
        issues.append(("cairn.manifest.json", (cp.stderr or cp.stdout or f"exit {cp.returncode}").strip()[:160]))
    else:
        issues.append(("cairn.manifest.json", "unexpected non-JSON output from cairnc proof verify"))
    return {"status": "failed" if issues else "ok", "entries": total, "verified": verified, "verified_cases": cases}, issues
def analyze(root: Path, diff_base: str | None = None, max_net_loc: int = 1500) -> dict:
    if max_net_loc < 0: raise ValueError("max-net-loc must be >= 0")
    cfg, ok_int = json.loads((root / "scripts" / "code-health-watch.json").read_text("utf-8")), lambda x: type(x) is int and x >= 0
    if not isinstance(cfg, dict): raise ValueError("config must be a JSON object")
    hr, watch, caps, libs, allow = cfg.get("headroom_lines", 250), cfg.get("large_files", {}), cfg.get("go_ratchets", {}), cfg.get("shell_libs", []), cfg.get("allowlist", {})
    if not (ok_int(hr) and isinstance(watch, dict) and isinstance(caps, dict) and isinstance(libs, list) and isinstance(allow, dict)
            and all(isinstance(k, str) and ok_int(v) for k, v in watch.items()) and all(k in GO_SIGNALS and ok_int(v) for k, v in caps.items())
            and all(isinstance(x, str) for x in libs) and all(isinstance(k, str) and isinstance(v, list) and all(isinstance(r, str) for r in v) for k, v in allow.items())):
        raise ValueError("invalid schema in code-health-watch.json")
    tracked, shell_libs = _list_files(root), set(libs)
    tset, seen_watch, rows, blocking, fired, ack, sh_n, py_n = set(tracked), set(), [], [], {}, 0, 0, 0
    go_totals, all_imports = dict.fromkeys(GO_SIGNALS, 0), set()
    def flag(p: str, ln: int, r: str, d: str, allow_ok: bool = True) -> None:
        nonlocal ack
        if allow_ok: fired.setdefault(p, set()).add(r)
        if allow_ok and r in allow.get(p, ()): ack += 1; return
        blocking.append({"path": p, "line": ln, "rule": r, "detail": d})
    for p in tracked:
        fp = root / p
        if not fp.is_file(): continue
        if (ceil := ceiling(p)) is not None or p in watch:
            n = fp.read_bytes().count(b"\n")
            if p in watch:
                seen_watch.add(p); base, limit = watch[p], watch[p] + hr
                rows.append({"path": p, "lines": n, "baseline": base, "delta": n - base, "remaining": limit - n, "ceiling": ceil})
                if n > limit: flag(p, 0, "watch-max-exceeded", f"{n} > {limit}", False)
                if (ceil is not None and n <= ceil) or base - n >= STALE_SHRINK: flag(p, 0, "watch-baseline-stale", f"{n} vs {base} (ceil {ceil})", False)
            elif ceil is not None and n > ceil: flag(p, 0, "large-file-unwatched", f"{n} > {ceil}", False)
        if p.endswith(".go"):
            gc, imps = scan_go(fp.read_text("utf-8", "replace")); all_imports.update(imps)
            for s, c in gc.items(): go_totals[s] += c
        elif p.startswith(("scripts/", "deploy/")) and p.endswith(".sh"):
            sh_n += 1; src = fp.read_text("utf-8", "replace"); slines, first = shell_lines(src), src.partition("\n")[0]
            if p not in shell_libs and (os.access(fp, os.X_OK) or first.startswith("#!")) and not (
                    re.match(r"^#!.*\s-[a-zA-Z]*[eu]", first) or any(STRICT_RE.search(c) for _, _, c in slines)):
                flag(p, 1, "shell-strict-flags", "missing set -e/-u")
            for ln, raw, code in slines:
                if "# risk-audit:" not in raw:
                    for rule, pat in SHELL_RULES:
                        if pat.search(code): flag(p, ln, rule, raw.strip()[:80])
        elif p.startswith(("scripts/", "deploy/")) and p.endswith(".py"):
            py_n += 1; src = fp.read_text("utf-8", "replace"); lines = src.splitlines()
            try: tree = ast.parse(src, filename=p)
            except SyntaxError as exc: flag(p, exc.lineno or 1, "python-syntax-error", str(exc)); continue
            for nd in (x for x in ast.walk(tree) if isinstance(x, ast.ExceptHandler)):
                hdr = lines[nd.lineno - 1]
                if nd.type is None and "# risk-audit:" not in hdr: flag(p, nd.lineno, "python-bare-except", hdr.strip()[:80])
                elif nd.type is not None and len(nd.body) == 1 and isinstance(nd.body[0], ast.Pass):
                    ctx = hdr + "\n" + lines[nd.body[0].lineno - 1]
                    if "# noqa" not in ctx and "# risk-audit:" not in ctx: flag(p, nd.lineno, "python-except-pass", hdr.strip()[:80])
    if (root / "go.mod").is_file():
        for ln, mod in gomod_direct_deps(root / "go.mod"):
            if not any(imp == mod or imp.startswith(mod + "/") for imp in all_imports): flag("go.mod", ln, "go-unused-dep", f"unused direct dep {mod}")
    for p in sorted(set(watch) - seen_watch): flag(p, 0, "watch-baseline-stale", "watched path missing", False)
    for p, rs in sorted(allow.items()):
        for r in (r for r in rs if r not in fired.get(p, ())): flag(p, 0, "allowlist-stale", f"unused rule {r}", False)
    for p in sorted(shell_libs - tset): flag(p, 0, "config-stale", "missing shell_lib", False)
    for sig, cap in sorted(caps.items()):
        if go_totals[sig] > cap: flag(".", 0, "go-ratchet-exceeded", f"{sig}: {go_totals[sig]} > cap {cap}", False)
    ca_files = sorted(p for p in tracked if p.startswith("spec/cairn/") and p.endswith(".ca") and (root / p).is_file())
    cl, ca_issues = cairn_lint(root, ca_files)
    for p, detail in ca_issues: flag(p, 0, "cairn-lint", detail, False)
    cm, cm_issues = cairn_manifest(root)
    for p, detail in cm_issues: flag(p, 0, "cairn-manifest", detail, False)
    db = None
    if diff_base is not None:
        add, rem, net = diff_bloat(root, diff_base)
        db = {"base": diff_base, "added": add, "deleted": rem, "net": net, "max_net_loc": max_net_loc, "warn": net > 500}
        if net > max_net_loc: flag(".", 0, "diff-net-bloat", f"{diff_base}..HEAD net={net} > {max_net_loc}", False)
    rows.sort(key=lambda r: (-r["lines"], r["path"]))
    res = {"ok": not blocking, "headroom_lines": hr, "large_files_watched": len(watch), "large_files": rows, "scripts_scanned": {"sh": sh_n, "py": py_n},
           "acknowledged": ack, "go_ratchets": {s: {"actual": go_totals[s], "cap": caps.get(s)} for s in GO_SIGNALS}, "cairn_lint": cl, "cairn_manifest": cm, "findings": blocking}
    if db is not None: res["diff_bloat"] = db
    return res

def ratchet_down(root: Path, res: dict) -> int:
    path = root / "scripts" / "code-health-watch.json"
    cfg, by_path, n = json.loads(path.read_text("utf-8")), {r["path"]: r for r in res["large_files"]}, 0
    for p, base in list(cfg.get("large_files", {}).items()):
        row = by_path.get(p)
        if row is None or (row["ceiling"] is not None and row["lines"] <= row["ceiling"]): del cfg["large_files"][p]; n += 1
        elif row["lines"] < base: cfg["large_files"][p] = row["lines"]; n += 1
    for sig, cap in list(cfg.get("go_ratchets", {}).items()):
        if (act := res["go_ratchets"][sig]["actual"]) < cap: cfg["go_ratchets"][sig] = act; n += 1
    if n: path.write_text(json.dumps(cfg, indent=2) + "\n", "utf-8")
    return n
def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Code-health watch, script risk, Go ratchets, and go.mod dep gate")
    for opt in ("--report", "--json", "--enforce", "--ratchet-down"): ap.add_argument(opt, action="store_true")
    ap.add_argument("--root", type=Path, default=Path(__file__).resolve().parent.parent)
    ap.add_argument("--diff-base", default=None)
    ap.add_argument("--max-net-loc", type=int, default=1500)
    args = ap.parse_args(argv)
    try: res = analyze(args.root.resolve(), args.diff_base, args.max_net_loc)
    except (OSError, ValueError, subprocess.CalledProcessError) as exc: print(f"code-health error: {exc}", file=sys.stderr); return 2
    if args.ratchet_down:
        print(f"code-health: ratcheted down {ratchet_down(args.root.resolve(), res)} entry(s)", file=sys.stderr)
        res = analyze(args.root.resolve(), args.diff_base, args.max_net_loc)
    if args.json: print(json.dumps(res, indent=2))
    else:
        print(f"code-health: watched={res['large_files_watched']} headroom=+{res['headroom_lines']} sh={res['scripts_scanned']['sh']} py={res['scripts_scanned']['py']} ack={res['acknowledged']} blocking={len(res['findings'])}")
        for r in res["large_files"][:5]: print(f"  top  {r['path']}: {r['lines']} ({r['delta']:+d}, rem {r['remaining']})")
        print("  go " + " ".join(f"{s}={v['actual']}/{v['cap']}" for s, v in res["go_ratchets"].items()))
        if (cl := res.get("cairn_lint")) and cl["status"] != "none":
            extra = f" ({cl['reason']}; {cl['files']} spec(s))" if cl["status"] == "skipped" else f" ({cl['files']} spec(s))"
            print(f"  cairn-lint: {cl['status']}{extra}")
        if (cm := res.get("cairn_manifest")) and cm["status"] != "none":
            extra = f" ({cm['reason']})" if cm["status"] == "skipped" else f" ({cm['verified']}/{cm['entries']} entries, {cm['verified_cases']} cases)"
            print(f"  cairn-manifest: {cm['status']}{extra}")
        if db := res.get("diff_bloat"):
            print(f"  diff-bloat({db['base']}..HEAD): +{db['added']}/-{db['deleted']} net={db['net']}")
            if db["warn"]: print(f"  WARN .:0 [diff-net-warn] {db['base']}..HEAD net={db['net']} > 500")
        for f in res["findings"]: print(f"  FAIL {f['path']}:{f['line']} [{f['rule']}] {f['detail']}")
    return 1 if (args.enforce and not res["ok"]) else 0
if __name__ == "__main__": raise SystemExit(main())
