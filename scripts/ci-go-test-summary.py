#!/usr/bin/env python3
"""Summarize a `go test -json` stream for the ADR-012 CI go-test job.

Usage: ci-go-test-summary.py <go-test.json>

Prints the fail/skip counts, skips grouped by package, and every skip
reason (privilege-gated sandbox tests skip on stock CI runners; making
those skips visible stops a green run from silently meaning "untested").
The skip reason rides on an `output` event (a "_test.go:NN: ..." line),
not on the `skip` event itself, so per-test output is tracked alongside.
Exits 1 if the stream contains any test failure events.
"""

import collections
import json
import re
import sys

REASON_RE = re.compile(r"_test\.go:\d+:")


def main(path: str) -> int:
    skips: list[dict] = []
    fails: list[dict] = []
    outputs: dict[tuple[str, str], list[str]] = collections.defaultdict(list)

    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            event = json.loads(line)
            action = event.get("Action")
            package = event.get("Package", "")
            test = event.get("Test", "")
            key = (package, test)
            if action == "output":
                text = event.get("Output", "").strip()
                if text:
                    outputs[key].append(text)
            elif action == "skip":
                skips.append(event)
            elif action == "fail":
                fails.append(event)

    def reason_for(event: dict) -> str:
        lines = outputs.get((event.get("Package", ""), event.get("Test", "")), [])
        # t.Skip/t.Skipf emits a "_test.go:NN: <reason>" output line.
        for text in reversed(lines):
            if REASON_RE.search(text) and not text.startswith("--- "):
                return text
        for text in reversed(lines):
            if not text.startswith(("=== RUN", "--- ", "PASS", "FAIL", "ok")):
                return text
        return ""

    by_package = collections.Counter(
        event["Package"].rsplit("/", 1)[-1] for event in skips
    )
    print(
        f"ADR-012 go-test summary: {len(fails)} fail event(s), "
        f"{len(skips)} skipped test(s)"
    )
    for package, count in sorted(by_package.items()):
        print(f"  skipped {count:3d} in {package}")
    for event in skips:
        package = event["Package"].rsplit("/", 1)[-1]
        reason = reason_for(event)
        label = event.get("Test") or "(package-level)"
        print(f"  SKIP {package}/{label}: {reason[:150]}")

    return 1 if fails else 0


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print(__doc__, file=sys.stderr)
        sys.exit(2)
    sys.exit(main(sys.argv[1]))
