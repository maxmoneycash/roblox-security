"""Output formats: terminal text, JSON, SARIF (GitHub code scanning), baselines."""

from __future__ import annotations

import json
from typing import Dict, List

from .analysis import RULES, Finding, Handler, Severity

DOCS = "https://github.com/maxmoneycash/roblox-security/blob/main/"
VERSION = "0.2.0"

_COLOR = {
    Severity.CRITICAL: "\033[1;31m",
    Severity.HIGH: "\033[31m",
    Severity.MEDIUM: "\033[33m",
    Severity.LOW: "\033[36m",
    Severity.INFO: "\033[90m",
}
_DIM, _BOLD, _RESET = "\033[2m", "\033[1m", "\033[0m"


class Painter:
    def __init__(self, enabled: bool):
        self.enabled = enabled

    def sev(self, s: Severity, text: str) -> str:
        return f"{_COLOR[s]}{text}{_RESET}" if self.enabled else text

    def dim(self, text: str) -> str:
        return f"{_DIM}{text}{_RESET}" if self.enabled else text

    def bold(self, text: str) -> str:
        return f"{_BOLD}{text}{_RESET}" if self.enabled else text


def _wrap(text: str, width: int, indent: str) -> List[str]:
    words, lines, cur = text.split(), [], ""
    for w in words:
        if cur and len(cur) + 1 + len(w) > width:
            lines.append(indent + cur)
            cur = w
        else:
            cur = f"{cur} {w}" if cur else w
    if cur:
        lines.append(indent + cur)
    return lines


def surface_rows(handlers: List[Handler]) -> List[dict]:
    rows = []
    for h in handlers:
        args = [p for p in h.params if p.status != "player"]
        rows.append(
            {
                "remote": h.label,
                "kind": h.kind,
                "path": h.path,
                "line": h.line,
                "arguments": [{"name": p.name, "status": p.status} for p in args],
            }
        )
    return rows


def surface_summary(handlers: List[Handler]) -> Dict[str, int]:
    total = len(handlers)
    clean = flagged = unvalidated = 0
    for h in handlers:
        statuses = {p.status for p in h.params if p.status != "player"}
        if "flagged" in statuses:
            flagged += 1
        elif "unvalidated" in statuses:
            unvalidated += 1
        else:
            clean += 1
    return {"handlers": total, "clean": clean, "unvalidated": unvalidated, "flagged": flagged}


def render_text(
    findings: List[Finding],
    handlers: List[Handler],
    scanned: int,
    color: bool,
    show_surface: bool,
    show_suggestions: bool,
    hidden: int = 0,
) -> str:
    p = Painter(color)
    out: List[str] = []
    summ = surface_summary(handlers)
    out.append(
        p.bold("game-auditor")
        + p.dim(f"  {scanned} scripts scanned, {summ['handlers']} remote handlers found")
    )
    out.append("")

    if show_surface and handlers:
        out.append(p.bold("Remote attack surface"))
        mark = {"validated": "ok", "flagged": "!!", "unvalidated": "??", "unused": "--"}
        for h in sorted(handlers, key=lambda h: (h.path, h.line)):
            args = [a for a in h.params if a.status != "player"]
            desc = ", ".join(f"{a.name}[{mark.get(a.status, '?')}]" for a in args) or "(no arguments)"
            worst = Severity.INFO
            if any(a.status == "flagged" for a in args):
                worst = Severity.HIGH
            elif any(a.status == "unvalidated" for a in args):
                worst = Severity.LOW
            out.append(f"  {p.sev(worst, h.label):<28} {desc}")
            out.append(p.dim(f"      {h.path}:{h.line}"))
        out.append(p.dim("  ok = validated   ?? = used without validation   !! = reaches a sink   -- = unused"))
        out.append("")

    if not findings:
        out.append("No findings." + (f" ({hidden} below the severity filter or baselined.)" if hidden else ""))
        out.append(p.dim("A clean report means the known patterns are absent, not that the game is secure."))
        return "\n".join(out)

    counts: Dict[Severity, int] = {}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    out.append(
        f"{len(findings)} finding(s): "
        + ", ".join(p.sev(s, f"{counts[s]} {s.label}") for s in sorted(counts, reverse=True))
        + (p.dim(f"   ({hidden} hidden by filters)") if hidden else "")
    )
    out.append("")

    for f in findings:
        out.append(f"{p.sev(f.severity, f.severity.label.upper().ljust(8))} {p.bold(f.rule)}  {f.title}")
        where = f"{f.path}:{f.line}"
        ctx = []
        if f.handler:
            ctx.append(f"remote: {f.handler}")
        if f.param:
            ctx.append(f"argument: {f.param}")
        out.append("  " + where + (p.dim("   " + "   ".join(ctx)) if ctx else ""))
        for line, note in sorted(f.related):
            out.append(p.dim(f"  {str(line).rjust(5)} |  {note}"))
        if f.snippet:
            out.append(f"  {str(f.line).rjust(5)} |  {f.snippet}")
        out.extend(_wrap(f.message, 92, "  "))
        if show_suggestions and f.suggestion:
            out.append(p.dim("  suggested replacement (Aegis):"))
            for row in f.suggestion.split("\n"):
                out.append(p.dim("      " + row))
        out.append(p.dim(f"  why and how to fix: {DOCS}{f.handbook}"))
        out.append("")

    if summ["handlers"]:
        out.append(
            p.dim(
                f"Remote handlers: {summ['handlers']} total, {summ['clean']} with every argument validated, "
                f"{summ['unvalidated']} using unvalidated arguments, {summ['flagged']} reaching a sink."
            )
        )
    return "\n".join(out)


def render_json(findings: List[Finding], handlers: List[Handler], scanned: int) -> str:
    return json.dumps(
        {
            "tool": "game-auditor",
            "version": VERSION,
            "scanned": scanned,
            "summary": surface_summary(handlers),
            "findings": [f.to_dict() for f in findings],
            "surface": surface_rows(handlers),
        },
        indent=2,
    )


_SARIF_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}
_SARIF_SCORE = {
    Severity.CRITICAL: "9.5",
    Severity.HIGH: "8.0",
    Severity.MEDIUM: "5.5",
    Severity.LOW: "3.0",
    Severity.INFO: "1.0",
}


def render_sarif(findings: List[Finding], base_path: str = "") -> str:
    rules = [
        {
            "id": rule_id,
            "name": rule_id,
            "shortDescription": {"text": title},
            "helpUri": DOCS + chapter,
        }
        for rule_id, (title, chapter) in sorted(RULES.items())
    ]
    results = []
    for f in findings:
        uri = (base_path.rstrip("/") + "/" + f.path) if base_path else f.path
        result = {
            "ruleId": f.rule,
            "level": _SARIF_LEVEL[f.severity],
            "message": {"text": f.message},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": uri.replace("\\", "/")},
                        "region": {"startLine": max(1, f.line)},
                    }
                }
            ],
            "partialFingerprints": {"gameAuditor/v1": f.fingerprint()},
            "properties": {"security-severity": _SARIF_SCORE[f.severity]},
        }
        if f.related:
            result["relatedLocations"] = [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": uri.replace("\\", "/")},
                        "region": {"startLine": max(1, line)},
                    },
                    "message": {"text": note},
                }
                for line, note in f.related
            ]
        results.append(result)
    return json.dumps(
        {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "game-auditor",
                            "version": VERSION,
                            "informationUri": DOCS + "tools/game-auditor/README.md",
                            "rules": rules,
                        }
                    },
                    "results": results,
                }
            ],
        },
        indent=2,
    )


def load_baseline(path: str) -> set:
    with open(path, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    return set(data.get("fingerprints", []))


def write_baseline(path: str, findings: List[Finding]) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(
            {"tool": "game-auditor", "version": VERSION, "fingerprints": sorted({f.fingerprint() for f in findings})},
            fh,
            indent=2,
        )
