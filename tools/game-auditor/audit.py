#!/usr/bin/env python3
"""
game-auditor: a static security auditor for Roblox experiences.

    python3 audit.py <place.rbxl | place.rbxlx | folder | file.luau> [options]

It finds every server-side remote handler, treats each argument after `player`
as attacker-controlled, and reports the ones that reach something that matters
(currency, DataStores, Instances, loops, other clients) without being checked.
It also scans for backdoor signatures, committed secrets, and check-then-act
races.

Offline and read-only: it never runs the code it scans and never touches the
network. Python 3.8+, standard library only. Run it on games you own.
"""

from __future__ import annotations

import argparse
import fnmatch
import os
import sys
from typing import List, Optional

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from gameaudit import report  # noqa: E402
from gameaudit.analysis import Finding, Handler, Severity, analyze_project  # noqa: E402
from gameaudit.inputs import InputError, Script, load_input  # noqa: E402


def _severity(value: str) -> Severity:
    try:
        return Severity[value.upper()]
    except KeyError:
        raise argparse.ArgumentTypeError(f"unknown severity '{value}' (info, low, medium, high, critical)")


def run(scripts: List[Script], suggestions: bool = True):
    result = analyze_project(scripts, with_suggestions=suggestions)
    findings: List[Finding] = result.findings
    handlers: List[Handler] = result.handlers
    findings.sort(key=lambda f: (-f.severity, f.path, f.line, f.rule))
    return findings, handlers


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(
        prog="game-auditor",
        description="Static security auditor for Roblox experiences (offline, read-only).",
    )
    ap.add_argument("paths", nargs="+", help=".rbxl/.rbxlx/.rbxm/.rbxmx file, a Rojo folder, or a .luau file")
    ap.add_argument("--format", choices=["text", "json", "sarif"], default="text")
    ap.add_argument("-o", "--output", help="write the report to this file instead of stdout")
    ap.add_argument("--min-severity", type=_severity, default=Severity.LOW, help="hide findings below this level")
    ap.add_argument("--fail-on", type=_severity, default=Severity.HIGH,
                    help="exit 1 if a finding at or above this level remains (default: high)")
    ap.add_argument("--surface", action="store_true", help="list every remote handler and the state of its arguments")
    ap.add_argument("--suggest", action="store_true", help="print a suggested Aegis RemoteGuard schema per handler")
    ap.add_argument("--exclude", action="append", default=[], metavar="GLOB",
                    help="skip scripts whose path matches (repeatable), e.g. --exclude '*/Packages/*'")
    ap.add_argument("--disable", action="append", default=[], metavar="RULE", help="turn a rule off, e.g. AE011")
    ap.add_argument("--baseline", metavar="FILE", help="ignore findings recorded in this baseline file")
    ap.add_argument("--write-baseline", metavar="FILE", help="record current findings as accepted and exit 0")
    ap.add_argument("--no-color", action="store_true")
    ap.add_argument("--version", action="version", version=f"game-auditor {report.VERSION}")
    args = ap.parse_args(argv)

    scripts: List[Script] = []
    try:
        for path in args.paths:
            loaded = load_input(path)
            if len(args.paths) > 1:
                prefix = os.path.basename(path.rstrip("/"))
                for s in loaded:
                    s.path = f"{prefix}/{s.path}" if os.path.isdir(path) else s.path
            scripts.extend(loaded)
    except InputError as exc:
        print(f"game-auditor: {exc}", file=sys.stderr)
        return 2

    if args.exclude:
        scripts = [s for s in scripts if not any(fnmatch.fnmatch(s.path, g) for g in args.exclude)]

    findings, handlers = run(scripts)
    total = len(findings)
    disabled = {d.upper() for d in args.disable}
    findings = [f for f in findings if f.rule not in disabled]

    if args.write_baseline:
        report.write_baseline(args.write_baseline, findings)
        print(f"game-auditor: recorded {len(findings)} finding(s) in {args.write_baseline}")
        return 0
    if args.baseline:
        try:
            known = report.load_baseline(args.baseline)
        except (OSError, ValueError) as exc:
            print(f"game-auditor: cannot read baseline: {exc}", file=sys.stderr)
            return 2
        findings = [f for f in findings if f.fingerprint() not in known]

    findings = [f for f in findings if f.severity >= args.min_severity]
    hidden = total - len(findings)

    if args.format == "json":
        text = report.render_json(findings, handlers, len(scripts))
    elif args.format == "sarif":
        base = args.paths[0] if len(args.paths) == 1 and os.path.isdir(args.paths[0]) else ""
        text = report.render_sarif(findings, base)
    else:
        color = (not args.no_color) and not args.output and sys.stdout.isatty() and "NO_COLOR" not in os.environ
        text = report.render_text(findings, handlers, len(scripts), color, args.surface, args.suggest, hidden)

    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(text + "\n")
    else:
        print(text)

    worst = max((f.severity for f in findings), default=Severity.INFO)
    return 1 if findings and worst >= args.fail_on else 0


if __name__ == "__main__":
    sys.exit(main())
