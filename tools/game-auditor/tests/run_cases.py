#!/usr/bin/env python3
"""
Line-accurate regression suite for game-auditor.

Every file under tests/cases/ is Luau with the expected findings written on the
lines that should be reported:

    player.leaderstats.Cash.Value += amount --> AE001

A line with no marker must produce no finding. The suite fails on any missing
finding and on any finding nobody asked for, so it guards against both missed
bugs and noise.

    python3 tests/run_cases.py
"""

from __future__ import annotations

import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

from gameaudit.analysis import analyze_project  # noqa: E402
from gameaudit.inputs import load_directory  # noqa: E402

MARK = re.compile(r"-->\s*((?:AE\d{3}[ ,]*)+)\s*$")


def main() -> int:
    cases = os.path.join(HERE, "cases")
    scripts = load_directory(cases)
    result = analyze_project(scripts)

    actual = {}
    for f in result.findings:
        actual.setdefault(f.path, set()).add((f.line, f.rule))

    failures = 0
    checked = 0
    for script in scripts:
        expected = set()
        for number, line in enumerate(script.source.split("\n"), start=1):
            m = MARK.search(line)
            if m:
                for rule in re.findall(r"AE\d{3}", m.group(1)):
                    expected.add((number, rule))
        got = actual.get(script.path, set())
        checked += len(expected | got)
        missing = sorted(expected - got)
        extra = sorted(got - expected)
        if missing or extra:
            failures += len(missing) + len(extra)
            print(f"FAIL {script.path}")
            lines = script.source.split("\n")
            for number, rule in missing:
                print(f"   missed    {rule} at line {number}: {lines[number - 1].strip()[:90]}")
            for number, rule in extra:
                print(f"   unwanted  {rule} at line {number}: {lines[number - 1].strip()[:90]}")
        else:
            print(f"ok   {script.path}  ({len(expected)} expected)")

    print(f"\ngame-auditor cases: {checked - failures} of {checked} line expectations met")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
