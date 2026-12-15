#!/usr/bin/env python3
"""Documentation consistency gate (Python 3 stdlib only).

Checks Markdown documentation in a repository root:

  1. Every relative inline Markdown link in ``README*.md`` and
     ``docs/**/*.md`` resolves to an existing file or directory *inside*
     the repository root.  Targets that resolve outside the root (for
     example ``../secret`` from a root README or an absolute
     ``/etc/hostname``) fail even when the host path exists.
     Fenced code blocks (``` / ~~~, including indented fences inside
     list items) and inline code spans are skipped, as are external
     targets (``http://``, ``https://``, ``mailto:`` and any other
     ``scheme:`` target).  A fenced block that is never closed is an
     explicit error instead of silently skipping the rest of the file.
  2. Every internal ``#anchor`` link resolves against GitHub-style
     heading slugs (Unicode letters/CJK/marks kept, punctuation removed,
     EACH surviving space turned into one ``-`` so ``Build & test``
     slugifies to ``build--test``; duplicate generated slugs get
     ``-1``/``-2`` suffixes against the set of already-generated anchors,
     so ``Foo``, ``Foo``, ``Foo-1`` become ``foo``, ``foo-1``,
     ``foo-1-1`` exactly like GitHub).  Anchors in local ``.md`` files
     that are not part of the scanned set (e.g. ``CONTRIB.md`` or
     ``sub/OTHER.md``) are parsed on demand.
  3. When both ``README.md`` and ``README.zh-CN.md`` exist, their ATX
     heading level sequences must be identical (same count and same
     ``#`` depth order).
  4. ``docs/feature-map/registry.json`` is validated as strict JSON when
     it exists: the top-level value must be an object, duplicate object
     keys are rejected and non-standard constants (``NaN``/``Infinity``)
     are rejected.  A missing registry is skipped gracefully.
  5. ``AGENTS.md`` at the repository root must exist (whenever ``go.mod``
     or ``internal/daemon/config.go`` is present) and reference the
     cross-repo design SSOT ``SPAWN-MANUAL.tree.md``; its relative links
     are also scanned.
  6. When ``internal/daemon/config.go`` exists, every top-level JSON
     config key in ``type Config struct`` (plus ``guardian.ensure`` when
     the Guardian config or terminal bridge RPC is present) must appear
     as a backticked or JSON-quoted token in both ``README.md`` and
     ``README.zh-CN.md`` (zero silent drift).

Usage:
    python3 -I scripts/check-docs.py [ROOT]

``ROOT`` defaults to the repository root inferred from this file's
location (``scripts/check-docs.py`` -> parent of ``scripts/``). The
optional argument lets ``scripts/test-check-docs.sh`` point the checker
at scratch fixtures.

Exit code 0 means every check passed; 1 means at least one problem.
"""

from __future__ import annotations

import json
import re
import sys
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import unquote

# An ATX heading: 1-6 hashes, whitespace, then the title. Trailing hashes
# (closing sequence) are stripped by the regex capture.
HEADING_RE = re.compile(r"^(#{1,6})[ \t]+(?P<title>.*?)[ \t]*#*[ \t]*$")
# A fenced code block opening/closing line. GitHub-flavoured Markdown allows
# up to three leading spaces for a top-level fence; fences inside list
# items can be indented further, so accept any leading spaces/tabs and let
# the state machine pair opener/closer by fence character and length.
FENCE_RE = re.compile(r"^[ \t]*(?P<fence>`{3,}|~{3,})(?P<info>.*)$")
# An inline Markdown link or image: [label](destination ...).
LINK_RE = re.compile(r"\[(?P<label>[^\]\n]*)\]\((?P<dest>[^)\n]+)\)")
# A scheme prefix such as http:, mailto:, spawn: (RFC 3986 scheme).
SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")
# HTML tags embedded in heading text.
HTML_TAG_RE = re.compile(r"<[^>]+>")
# Markdown link/image syntax used inside a heading (keep the label).
HEADING_LINK_RE = re.compile(r"!?\[([^\]]*)\]\([^)]*\)")
# Go struct field with a json tag at top level of Config.
CONFIG_STRUCT_RE = re.compile(r"^type\s+Config\s+struct\s*\{")
CONFIG_EXPORTED_RE = re.compile(r"^\s+[A-Z][A-Za-z0-9_]*\b")
JSON_TAG_RE = re.compile(r'`[^`]*\bjson:"([^",`]+)(?:,[^"`]*)?"')
MANUAL_SSOT_MARKER = "SPAWN-MANUAL.tree.md"
GUARDIAN_ENSURE_RPC = "guardian.ensure"


@dataclass
class Heading:
    level: int
    slug: str
    text: str


@dataclass
class DocFile:
    path: Path
    rel: str
    headings: list[Heading] = field(default_factory=list)
    anchors: set[str] = field(default_factory=set)
    # (line number, raw destination) for every link outside code.
    links: list[tuple[int, str]] = field(default_factory=list)
    # Set when the file ends while a fenced block is still open.
    fence_error: str | None = None


def github_slug(title: str) -> str:
    """Return the GitHub-style anchor slug for a heading title.

    Mirrors github-slugger closely enough for ASCII and CJK docs:
    Markdown link labels and HTML tags are unwrapped first, then Unicode
    letters/numbers/marks/connector punctuation (e.g. ``_``) and hyphens
    are kept while other punctuation/symbols are dropped.  Every
    surviving space becomes its own hyphen (spaces that surrounded a
    removed punctuation character therefore produce consecutive hyphens,
    e.g. ``Build & test`` -> ``build--test``), matching GitHub.
    """
    text = HTML_TAG_RE.sub("", title)
    text = HEADING_LINK_RE.sub(r"\1", text)
    text = text.replace("`", "")
    text = text.lower()

    kept: list[str] = []
    for ch in text:
        cat = unicodedata.category(ch)
        if ch == "-" or ch.isspace():
            kept.append(ch)
        elif cat[0] in ("L", "N", "M") or cat == "Pc":
            kept.append(ch)
        # everything else (punctuation like 、 & / . ( ) :, symbols) is dropped
    return "".join(kept).strip().replace(" ", "-")


def strip_inline_code(line: str) -> str:
    """Replace inline code spans in ``line`` with spaces of equal length.

    Handles matching backtick runs (`` `code` `` and `` ``a ` b`` ``).
    Replacing rather than deleting keeps column positions stable and
    prevents text outside a span from concatenating.
    """
    chars = list(line)
    n = len(chars)
    i = 0
    while i < n:
        if chars[i] != "`":
            i += 1
            continue
        run_start = i
        j = i
        while j < n and chars[j] == "`":
            j += 1
        run_len = j - run_start

        close_start = -1
        k = j
        while k < n:
            if chars[k] == "`":
                m = k
                while m < n and chars[m] == "`":
                    m += 1
                if m - k == run_len:
                    close_start = k
                    break
                k = m
            else:
                k += 1

        if close_start == -1:
            # Unmatched backticks: leave the line untouched from here on.
            break
        close_end = close_start + run_len
        for p in range(run_start, close_end):
            chars[p] = " "
        i = close_end
    return "".join(chars)


def parse_markdown(path: Path, root: Path) -> DocFile:
    """Parse one Markdown file into headings, anchors and link targets."""
    rel = path.relative_to(root).as_posix()
    doc = DocFile(path=path, rel=rel)
    text = path.read_text(encoding="utf-8")

    fence_char = ""
    fence_len = 0
    fence_open_line = 0

    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        fence_match = FENCE_RE.match(raw_line)
        if fence_char:
            if fence_match:
                fence = fence_match.group("fence")
                info = fence_match.group("info").strip()
                if fence[0] == fence_char and len(fence) >= fence_len and info == "":
                    fence_char = ""
                    fence_len = 0
                    fence_open_line = 0
            continue

        if fence_match:
            fence = fence_match.group("fence")
            fence_char = fence[0]
            fence_len = len(fence)
            fence_open_line = lineno
            continue

        heading_match = HEADING_RE.match(raw_line)
        if heading_match:
            level = len(heading_match.group(1))
            title = heading_match.group("title")
            base = github_slug(title)
            # Collision resolution against ALL generated slugs (not just
            # the base heading counts), mirroring GitHub: a heading whose
            # own base slug was already produced by an earlier duplicate
            # (e.g. the third ``Foo-1`` after ``Foo``/``Foo``) gets the
            # next free ``-N`` suffix appended to its own base.
            slug = base
            suffix = 1
            while slug in doc.anchors:
                slug = f"{base}-{suffix}"
                suffix += 1
            doc.headings.append(Heading(level=level, slug=slug, text=title))
            doc.anchors.add(slug)

        visible = strip_inline_code(raw_line)
        for link in LINK_RE.finditer(visible):
            dest = link.group("dest").strip()
            # Drop an optional title ("...") or ('...') and angle wrapping.
            dest = dest.split()[0] if dest.split() else dest
            if dest.startswith("<") and ">" in dest:
                dest = dest[1 : dest.index(">")]
            doc.links.append((lineno, dest))

    if fence_char:
        opener = "`" * fence_len if fence_char == "`" else "~" * fence_len
        doc.fence_error = (
            f"line {fence_open_line}: unclosed fenced code block "
            f"(opener {opener!r} at line {fence_open_line} has no matching "
            f"closing fence before end of file); links/headings after the "
            f"opener were not scanned"
        )

    return doc


def discover_markdown(root: Path) -> list[Path]:
    """Return README*.md, AGENTS.md (if present), and docs/**/*.md, sorted."""
    found: list[Path] = []
    seen: set[Path] = set()

    def add(path: Path) -> None:
        resolved = path.resolve()
        if path.is_file() and resolved not in seen:
            seen.add(resolved)
            found.append(path)

    for path in sorted(root.glob("README*.md")):
        add(path)
    add(root / "AGENTS.md")
    docs_dir = root / "docs"
    if docs_dir.is_dir():
        for path in sorted(docs_dir.rglob("*.md")):
            add(path)
    return found


def split_target(target: str) -> tuple[str, str]:
    """Split a link destination into (path part, anchor), unquoted."""
    path_part, has_hash, anchor = target.partition("#")
    path_part = path_part.split("?", 1)[0]
    return unquote(path_part), unquote(anchor) if has_hash else ""


def _is_relative_to(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False


def check_links(docs: list[DocFile], root: Path) -> list[str]:
    """Validate every relative link and anchor; return problem strings."""
    root_resolved = root.resolve()
    by_resolved: dict[Path, DocFile] = {doc.path.resolve(): doc for doc in docs}
    problems: list[str] = []
    relative_count = 0
    anchor_count = 0

    for doc in docs:
        for lineno, target in doc.links:
            if not target or SCHEME_RE.match(target):
                continue
            path_part, anchor = split_target(target)

            if path_part == "":
                # Pure in-page anchor: #heading
                if anchor:
                    anchor_count += 1
                    if anchor not in doc.anchors:
                        problems.append(
                            f"{doc.rel}:{lineno}: broken anchor #{anchor} "
                            f"(no heading slug matches in {doc.rel})"
                        )
                continue

            relative_count += 1
            target_path = (doc.path.parent / path_part).resolve()

            # Fail closed on repo-escaping targets regardless of whether
            # the host path exists (e.g. ../secret or /etc/hostname).
            if not _is_relative_to(target_path, root_resolved):
                problems.append(
                    f"{doc.rel}:{lineno}: link target escapes repository root "
                    f"{root_resolved} via {target!r} -> {target_path}"
                )
                continue

            if not target_path.exists():
                problems.append(
                    f"{doc.rel}:{lineno}: broken relative link {target!r} "
                    f"-> {target_path.relative_to(root_resolved)}"
                )
                continue

            if anchor:
                anchor_count += 1
                target_doc = by_resolved.get(target_path)
                if target_doc is None:
                    # The destination is not one of the scanned Markdown
                    # files (e.g. a directory or a non-md asset).  A local
                    # .md file outside README*/docs/** is parsed on demand
                    # so its #anchor targets are still checked.
                    if target_path.is_file() and target_path.suffix.lower() == ".md":
                        target_doc = parse_markdown(target_path, root)
                        by_resolved[target_path] = target_doc
                        if target_doc.fence_error:
                            problems.append(f"{target_doc.rel}: {target_doc.fence_error}")
                    else:
                        continue
                if anchor not in target_doc.anchors:
                    problems.append(
                        f"{doc.rel}:{lineno}: broken anchor #{anchor} in "
                        f"{target_doc.rel} (link {target!r})"
                    )

    print(
        f"check-docs: scanned {len(docs)} markdown file(s); "
        f"relative links checked={relative_count}; anchors checked={anchor_count}"
    )
    return problems


def check_heading_parity(root: Path) -> list[str]:
    """Compare README.md and README.zh-CN.md heading level sequences."""
    en_path = root / "README.md"
    zh_path = root / "README.zh-CN.md"
    if not en_path.is_file() or not zh_path.is_file():
        print("check-docs: heading parity skipped (README.md or README.zh-CN.md absent)")
        return []

    en = parse_markdown(en_path, root)
    zh = parse_markdown(zh_path, root)
    en_levels = [h.level for h in en.headings]
    zh_levels = [h.level for h in zh.headings]

    print(
        f"check-docs: heading parity README.md ({len(en_levels)} headings) vs "
        f"README.zh-CN.md ({len(zh_levels)} headings)"
    )
    if en_levels == zh_levels:
        print("check-docs: heading level sequences match")
        return []

    problems = [
        f"README.md vs README.zh-CN.md heading structure mismatch: "
        f"levels {en_levels} != {zh_levels}"
    ]
    for idx, (a, b) in enumerate(zip(en_levels, zh_levels), start=1):
        if a != b:
            problems.append(
                f"  first divergence at heading #{idx}: README.md level {a} "
                f"({en.headings[idx - 1].text!r}) vs README.zh-CN.md level {b} "
                f"({zh.headings[idx - 1].text!r})"
            )
            break
    if len(en_levels) != len(zh_levels):
        problems.append(
            f"  heading count differs: {len(en_levels)} vs {len(zh_levels)}"
        )
    return problems


def _reject_duplicate_json_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    """object_pairs_hook that rejects repeated object keys."""
    obj: dict[str, object] = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate object key {key!r}")
        obj[key] = value
    return obj


def _reject_json_constant(value: str) -> None:
    """parse_constant hook that rejects NaN/Infinity/-Infinity."""
    raise ValueError(f"non-standard JSON constant {value!r} (NaN/Infinity are not valid JSON)")


def check_registry(root: Path) -> list[str]:
    """Validate docs/feature-map/registry.json as strict JSON when present."""
    registry = root / "docs" / "feature-map" / "registry.json"
    if not registry.is_file():
        print("check-docs: docs/feature-map/registry.json absent; registry check skipped")
        return []
    try:
        data = json.loads(
            registry.read_text(encoding="utf-8"),
            object_pairs_hook=_reject_duplicate_json_keys,
            parse_constant=_reject_json_constant,
        )
    except (json.JSONDecodeError, ValueError, OSError) as exc:
        return [f"docs/feature-map/registry.json: invalid JSON: {exc}"]
    if not isinstance(data, dict):
        return ["docs/feature-map/registry.json: top-level JSON value must be an object"]
    version = data.get("version", "unknown")
    print(f"check-docs: docs/feature-map/registry.json valid JSON (version={version})")
    return []


def check_agents_doc(root: Path) -> list[str]:
    """Verify root AGENTS.md exists in repo trees and cites SPAWN-MANUAL.tree.md."""
    agents_path = root / "AGENTS.md"
    repo_present = (root / "go.mod").is_file() or (root / "internal" / "daemon" / "config.go").is_file()
    if not repo_present and not agents_path.is_file():
        print("check-docs: AGENTS.md check skipped (minimal fixture without repo root)")
        return []
    if not agents_path.is_file():
        return [f"AGENTS.md: missing at repository root (must reference {MANUAL_SSOT_MARKER})"]
    text = agents_path.read_text(encoding="utf-8")
    if MANUAL_SSOT_MARKER not in text:
        return [f"AGENTS.md: missing cross-repo design SSOT reference to {MANUAL_SSOT_MARKER}"]
    print(f"check-docs: AGENTS.md present and references {MANUAL_SSOT_MARKER}")
    return []


def extract_config_keys(config_go: Path) -> tuple[list[str], str | None]:
    """Extract top-level exported JSON keys from `type Config struct` in config.go."""
    lines = config_go.read_text(encoding="utf-8").splitlines()
    in_struct = False
    depth = 0
    inline_exported = False
    keys: list[str] = []
    seen: set[str] = set()

    def record(tag_match: re.Match[str] | None) -> None:
        if tag_match:
            key = tag_match.group(1)
            if key and key != "-" and key not in seen:
                seen.add(key)
                keys.append(key)

    for raw in lines:
        code = raw.split("//", 1)[0]
        if not in_struct:
            if CONFIG_STRUCT_RE.match(code):
                in_struct = True
                depth = code.count("{") - code.count("}")
                if depth <= 0:
                    break
            continue
        next_depth = depth + code.count("{") - code.count("}")
        if depth == 1:
            if CONFIG_EXPORTED_RE.match(code):
                if next_depth > 1:
                    inline_exported = True
                else:
                    record(JSON_TAG_RE.search(code))
        elif depth > 1 and next_depth == 1 and inline_exported:
            inline_exported = False
            record(JSON_TAG_RE.search(code))
        depth = next_depth
        if depth <= 0:
            break

    if not in_struct or not keys:
        return [], f"{config_go.name}: failed to parse top-level JSON keys from `type Config struct`"
    return keys, None


def _has_doc_token(text: str, token: str) -> bool:
    escaped = re.escape(token)
    return re.search(rf'(?:`{escaped}`|"{escaped}")', text) is not None


def check_source_doc_parity(root: Path) -> list[str]:
    """Verify internal/daemon/config.go keys and guardian.ensure appear in both READMEs."""
    config_go = root / "internal" / "daemon" / "config.go"
    if not config_go.is_file():
        print("check-docs: internal/daemon/config.go absent; source parity check skipped")
        return []

    keys, err = extract_config_keys(config_go)
    if err is not None:
        return [err]

    required = list(keys)
    bridge_paths = [root / "agentobs" / "bridge.go", root / "agentexec" / "observe_discover.go"]
    has_ensure = "guardian" in keys or any(
        p.is_file() and f'"{GUARDIAN_ENSURE_RPC}"' in p.read_text(encoding="utf-8")
        for p in bridge_paths
    )
    if has_ensure and GUARDIAN_ENSURE_RPC not in required:
        required.append(GUARDIAN_ENSURE_RPC)

    problems: list[str] = []
    for rel_name in ("README.md", "README.zh-CN.md"):
        doc_path = root / rel_name
        if not doc_path.is_file():
            problems.append(f"{rel_name}: missing for source parity check")
            continue
        text = doc_path.read_text(encoding="utf-8")
        missing = [tok for tok in required if not _has_doc_token(text, tok)]
        if missing:
            problems.append(
                f"{rel_name}: missing documented config/RPC key(s): {', '.join(missing)}"
            )

    if not problems:
        print(
            f"check-docs: source parity OK ({len(required)} config/RPC token(s) "
            f"verified in README.md and README.zh-CN.md)"
        )
    return problems


def main(argv: list[str]) -> int:
    if len(argv) > 1:
        root = Path(argv[1]).resolve()
    else:
        root = Path(__file__).resolve().parent.parent

    if not root.is_dir():
        print(f"check-docs: ERROR: root directory does not exist: {root}", file=sys.stderr)
        return 2

    print(f"check-docs: root={root}")
    markdown_files = discover_markdown(root)
    if not markdown_files:
        print("check-docs: no README*.md or docs/**/*.md files found")

    docs = [parse_markdown(path, root) for path in markdown_files]

    problems: list[str] = []
    for doc in docs:
        if doc.fence_error:
            problems.append(f"{doc.rel}: {doc.fence_error}")
    problems.extend(check_links(docs, root))
    problems.extend(check_heading_parity(root))
    problems.extend(check_registry(root))
    problems.extend(check_agents_doc(root))
    problems.extend(check_source_doc_parity(root))

    if problems:
        for problem in problems:
            print(f"ERROR: {problem}", file=sys.stderr)
        print(f"check-docs: FAIL: {len(problems)} problem(s)", file=sys.stderr)
        return 1

    print("check-docs: OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
