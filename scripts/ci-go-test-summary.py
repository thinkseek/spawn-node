#!/usr/bin/env python3
"""Summarize a `go test -json` stream for the ADR-012 CI go-test job.

Usage: ci-go-test-summary.py <go-test.json>

Prints the fail/skip counts, skips grouped by package, and every skip
reason (privilege-gated sandbox tests skip on stock CI runners; making
those skips visible stops a green run from silently meaning "untested").
Exits 1 if the stream contains any test failure events.
"""

import collections
import json
import sys


def main(path: str) -> int:
    skips: list[dict] = []
    fails: list[dict] = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            event = json.loads(line)
            action = event.get("Action")
            if action == "skip":
                skips.append(event)
            elif action == "fail":
                fails.append(event)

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
        reason = " ".join((event.get("Output") or "").split())
        print(f"  SKIP {package}/{event.get('Test', '?')}: {reason[:150]}")

    return 1 if fails else 0


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print(__doc__, file=sys.stderr)
        sys.exit(2)
    sys.exit(main(sys.argv[1]))
