#!/usr/bin/env python3
"""
game-auditor — a static security auditor for Roblox experiences.

It scans the scripts in a project and flags the vulnerability classes that
actually get real games duped, defaced, and drained: unvalidated RemoteEvents,
client-trusted currency, loadstring, requiring untrusted asset IDs, secrets
committed in source, and server/client confusion. Every finding links to the
chapter of the handbook that explains the fix.

It reads two kinds of input, no Roblox install required:
  * a directory of `.luau` / `.lua` files (a Rojo source tree), or
  * a Roblox XML place/model file (`.rbxlx` / `.rbxmx`), from which it extracts
    each script's Source and the class/ancestry that tells it client vs server.

It does NOT execute anything it scans, send anything anywhere, or need
credentials. Run it on code you own.

Usage:
    python3 -I audit.py <path> [--format text|json] [--min-severity low]
                               [--fail-on high] [--no-color]

Exit code is nonzero if any finding at or above --fail-on (default: high) is
found, so it drops straight into CI.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from enum import IntEnum
from typing import Callable, Iterable, Optional


class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @property
    def label(self) -> str:
        return self.name.lower()


def severity_from_str(value: str) -> Severity:
    try:
        return Severity[value.upper()]
    except KeyError:
        raise argparse.ArgumentTypeError(f"unknown severity '{value}'")


# How a script executes, inferred from file name/path or XML class + RunContext.
# This matters: "LocalPlayer in a Server script" is a bug; in a client script it
# is normal. Context-free regex tools get this wrong constantly.
SERVER = "server"
CLIENT = "client"
MODULE = "module"  # could run in either context; judged conservatively
UNKNOWN = "unknown"


@dataclass
class Script:
    path: str  # display path (file path, or Instance ancestry for XML)
    source: str
    context: str  # SERVER / CLIENT / MODULE / UNKNOWN


@dataclass
class Finding:
    rule: str
    severity: Severity
    path: str
    line: int
    message: str
    handbook: str
    snippet: str = ""

    def to_dict(self) -> dict:
        return {
            "rule": self.rule,
            "severity": self.severity.label,
            "path": self.path,
            "line": self.line,
            "message": self.message,
            "handbook": self.handbook,
            "snippet": self.snippet,
        }


# --------------------------------------------------------------------------- #
# Input loading
# --------------------------------------------------------------------------- #

CLIENT_PATH_HINTS = (
    "starterplayerscripts",
    "startercharacterscripts",
    "startergui",
    "starterpack",
    "replicatedfirst",
    "/client/",
    "\\client\\",
)
SERVER_PATH_HINTS = (
    "serverscriptservice",
    "serverstorage",
    "/server/",
    "\\server\\",
)


def context_from_filename(path: str) -> str:
    low = path.lower()
    if low.endswith(".server.luau") or low.endswith(".server.lua"):
        return SERVER
    if low.endswith(".client.luau") or low.endswith(".client.lua"):
        return CLIENT
    for hint in CLIENT_PATH_HINTS:
        if hint in low:
            return CLIENT
    for hint in SERVER_PATH_HINTS:
        if hint in low:
            return SERVER
    # A bare Module/`init` with no location hint: treat as module.
    return MODULE


def load_directory(root: str) -> list[Script]:
    scripts: list[Script] = []
    skip_dirs = {".git", "node_modules", "Packages", "ServerPackages", "DevPackages", "__pycache__"}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in skip_dirs]
        for name in filenames:
            if not (name.endswith(".luau") or name.endswith(".lua")):
                continue
            full = os.path.join(dirpath, name)
            try:
                with open(full, "r", encoding="utf-8", errors="replace") as fh:
                    source = fh.read()
            except OSError as exc:
                print(f"warning: could not read {full}: {exc}", file=sys.stderr)
                continue
            rel = os.path.relpath(full, root)
            scripts.append(Script(path=rel, source=source, context=context_from_filename(rel)))
    return scripts


def _strip_ns(tag: str) -> str:
    return tag.split("}", 1)[-1] if "}" in tag else tag


def context_from_xml(class_name: str, run_context: Optional[str], ancestry: str) -> str:
    low = ancestry.lower()
    if class_name == "LocalScript":
        return CLIENT
    if class_name == "Script":
        # RunContext overrides the default server execution.
        if run_context in ("1", "Client"):
            return CLIENT
        if run_context in ("2", "Server"):
            return SERVER
        # Legacy default: a Script runs on the server, unless it lives somewhere
        # only a client would run it.
        for hint in CLIENT_PATH_HINTS:
            if hint.strip("/\\") in low:
                return CLIENT
        return SERVER
    return MODULE  # ModuleScript


def load_xml(path: str) -> list[Script]:
    tree = ET.parse(path)
    root = tree.getroot()
    scripts: list[Script] = []

    def walk(node: ET.Element, ancestry: str) -> None:
        tag = _strip_ns(node.tag)
        if tag == "Item":
            class_name = node.get("class", "")
            # Find this item's Name and Source and RunContext among its direct
            # <Properties> children.
            name = class_name
            source = None
            run_context = None
            props = node.find("Properties")
            if props is None:
                props = node.find("{*}Properties")
            if props is not None:
                for prop in props:
                    pname = prop.get("name", "")
                    if pname == "Name":
                        name = (prop.text or "").strip() or class_name
                    elif pname == "Source":
                        source = prop.text or ""
                    elif pname in ("RunContext", "ScriptGuid"):
                        if pname == "RunContext":
                            run_context = (prop.text or "").strip()
            here = f"{ancestry}/{name}" if ancestry else name
            if class_name in ("Script", "LocalScript", "ModuleScript") and source:
                scripts.append(
                    Script(
                        path=here,
                        source=source,
                        context=context_from_xml(class_name, run_context, here),
                    )
                )
            for child in node:
                walk(child, here)
        else:
            for child in node:
                walk(child, ancestry)

    walk(root, "")
    return scripts


def load_input(path: str) -> list[Script]:
    if os.path.isdir(path):
        return load_directory(path)
    low = path.lower()
    if low.endswith((".rbxlx", ".rbxmx")):
        return load_xml(path)
    if low.endswith((".luau", ".lua")):
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return [Script(path=path, source=fh.read(), context=context_from_filename(path))]
    if low.endswith((".rbxl", ".rbxm")):
        raise SystemExit(
            "error: binary .rbxl/.rbxm is not readable directly. In Studio, save as "
            ".rbxlx/.rbxmx (File > Save As), or point this at your Rojo source tree."
        )
    raise SystemExit(f"error: don't know how to read '{path}' (expected a dir, .luau, or .rbxlx/.rbxmx)")


# --------------------------------------------------------------------------- #
# Rules
# --------------------------------------------------------------------------- #

HANDBOOK = {
    "remotes": "docs/handbook/03-remote-security.md",
    "trust": "docs/handbook/02-client-server-trust.md",
    "economy": "docs/handbook/04-economy-and-duping.md",
    "taxonomy": "docs/handbook/01-exploit-taxonomy.md",
    "detect": "docs/handbook/06-detection-and-response.md",
    "ownership": "docs/handbook/00-threat-model.md",
}

# Tokens that indicate an argument is being validated near a remote handler.
VALIDATION_TOKENS = re.compile(
    r"(typeof\s*\(|type\s*\(|assert\s*\(|:IsA\s*\(|Validate\.|RemoteGuard|"
    r"\bt\.[A-Za-z]|tonumber\s*\(|tostring\s*\(|math\.clamp|#\w+\s*[<>~=])"
)
# Tokens that indicate the handler reaches a dangerous sink without validation.
SINK_TOKENS = re.compile(
    r"(leaderstats|\.Value\s*=|:SetAsync|:UpdateAsync|:IncrementAsync|Instance\.new|"
    r":Destroy\s*\(|HttpService|:FireAllClients|MarketplaceService|:Kick\s*\(|"
    r"\b[Cc]ash\b|\b[Cc]oins?\b|\b[Mm]oney\b|\b[Gg]ems?\b|\b[Pp]oints?\b)"
)

REMOTE_HANDLER = re.compile(r"OnServerEvent\s*:\s*Connect|OnServerInvoke\s*=")
LOADSTRING = re.compile(r"\bloadstring\s*\(")
REQUIRE_ID = re.compile(r"\brequire\s*\(\s*\d{3,}\s*\)")
LOCALPLAYER = re.compile(r"\.LocalPlayer\b|:GetMouse\s*\(|UserInputService|game\.Players\.LocalPlayer")
FE_OFF = re.compile(r"FilteringEnabled\s*=\s*false")
SECRET = re.compile(
    r"(?i)(api[_-]?key|secret|password|passwd|bearer\s+[A-Za-z0-9._-]{8,}|"
    r"authorization\s*=|x-api-key|[A-Za-z0-9_-]{24,}\.[A-Za-z0-9_-]{6,})"
)
CURRENCY_WRITE = re.compile(
    r"(?i)(leaderstats|\b(cash|coins?|money|gems?|robux|points?|gold|credits?)\b)[^\n]{0,40}\.Value\s*="
)
HTTP_CALL = re.compile(r":(GetAsync|PostAsync|RequestAsync)\s*\(\s*(['\"]?)")
NAME_AUTH = re.compile(r"\.Name\s*(==|~=)\s*['\"]")
NET_OWNER = re.compile(r":SetNetworkOwner\s*\(\s*([^)\s,]*)")


def lines_of(source: str) -> list[str]:
    return source.splitlines()


def iter_matches(pattern: re.Pattern, source: str) -> Iterable[tuple[int, str]]:
    for i, line in enumerate(source.splitlines(), start=1):
        if _is_comment(line):
            continue
        if pattern.search(line):
            yield i, line.strip()


def _is_comment(line: str) -> bool:
    stripped = line.lstrip()
    return stripped.startswith("--")


@dataclass
class Rule:
    id: str
    severity: Severity
    handbook: str
    run: Callable[[Script], list[Finding]]


def rule_unvalidated_remote(script: Script) -> list[Finding]:
    # Only server-side handlers matter here.
    if script.context not in (SERVER, MODULE, UNKNOWN):
        return []
    findings: list[Finding] = []
    src_lines = lines_of(script.source)
    for i, line in enumerate(src_lines, start=1):
        if _is_comment(line):
            continue
        if not REMOTE_HANDLER.search(line):
            continue
        # Look at the handler body window (next ~25 lines) for validation vs sink.
        window = "\n".join(src_lines[i - 1 : i + 25])
        validated = bool(VALIDATION_TOKENS.search(window))
        reaches_sink = bool(SINK_TOKENS.search(window))
        if validated:
            continue
        if reaches_sink:
            findings.append(
                Finding(
                    rule="AE001",
                    severity=Severity.CRITICAL,
                    path=script.path,
                    line=i,
                    message=(
                        "Server remote handler reaches a state-changing sink (currency, "
                        "DataStore, Instance creation, Kick, ...) with no visible argument "
                        "validation. The client controls these arguments entirely."
                    ),
                    handbook=HANDBOOK["remotes"],
                    snippet=line.strip(),
                )
            )
        else:
            findings.append(
                Finding(
                    rule="AE002",
                    severity=Severity.MEDIUM,
                    path=script.path,
                    line=i,
                    message=(
                        "Server remote handler with no visible argument validation. Validate "
                        "every argument before use (see Aegis.RemoteGuard)."
                    ),
                    handbook=HANDBOOK["remotes"],
                    snippet=line.strip(),
                )
            )
    return findings


def rule_client_currency(script: Script) -> list[Finding]:
    if script.context != CLIENT:
        return []
    findings = []
    for i, line in iter_matches(CURRENCY_WRITE, script.source):
        findings.append(
            Finding(
                rule="AE003",
                severity=Severity.HIGH,
                path=script.path,
                line=i,
                message=(
                    "Currency/leaderstats value written from a CLIENT script. The client "
                    "cannot be trusted to set its own balance; the server must own it."
                ),
                handbook=HANDBOOK["economy"],
                snippet=line,
            )
        )
    return findings


def rule_loadstring(script: Script) -> list[Finding]:
    findings = []
    for i, line in iter_matches(LOADSTRING, script.source):
        findings.append(
            Finding(
                rule="AE004",
                severity=Severity.CRITICAL,
                path=script.path,
                line=i,
                message=(
                    "loadstring() executes arbitrary strings as code. If any part of that "
                    "string can come from replicated/remote/DataStore input, it is remote "
                    "code execution. Avoid it; if you must, never build it from external data."
                ),
                handbook=HANDBOOK["taxonomy"],
                snippet=line,
            )
        )
    return findings


def rule_require_id(script: Script) -> list[Finding]:
    findings = []
    for i, line in iter_matches(REQUIRE_ID, script.source):
        findings.append(
            Finding(
                rule="AE005",
                severity=Severity.HIGH,
                path=script.path,
                line=i,
                message=(
                    "require() of a raw asset ID pulls and runs code from an asset you do not "
                    "control. A compromised or swapped model becomes code execution in your game."
                ),
                handbook=HANDBOOK["taxonomy"],
                snippet=line,
            )
        )
    return findings


def rule_localplayer_on_server(script: Script) -> list[Finding]:
    if script.context != SERVER:
        return []
    findings = []
    for i, line in iter_matches(LOCALPLAYER, script.source):
        findings.append(
            Finding(
                rule="AE006",
                severity=Severity.MEDIUM,
                path=script.path,
                line=i,
                message=(
                    "Client-only API (LocalPlayer / input service) referenced in a SERVER "
                    "script. Either the context is mislabeled or the logic assumes a single "
                    "trusted client — both are red flags for client-trust bugs."
                ),
                handbook=HANDBOOK["trust"],
                snippet=line,
            )
        )
    return findings


def rule_filtering_off(script: Script) -> list[Finding]:
    findings = []
    for i, line in iter_matches(FE_OFF, script.source):
        findings.append(
            Finding(
                rule="AE007",
                severity=Severity.CRITICAL,
                path=script.path,
                line=i,
                message=(
                    "FilteringEnabled set to false disables server-side filtering entirely: "
                    "any client can replicate anything to every other client. Never ship this."
                ),
                handbook=HANDBOOK["trust"],
                snippet=line,
            )
        )
    return findings


def rule_secret(script: Script) -> list[Finding]:
    findings = []
    for i, line in iter_matches(SECRET, script.source):
        # Secrets in a CLIENT script are worse: they ship to every player's machine.
        sev = Severity.CRITICAL if script.context == CLIENT else Severity.HIGH
        findings.append(
            Finding(
                rule="AE008",
                severity=sev,
                path=script.path,
                line=i,
                message=(
                    "Possible hard-coded secret/credential in source. Anything in a client "
                    "or replicated script is readable by any player. Use Secrets Store / "
                    "server-only configuration, and rotate anything already committed."
                ),
                handbook=HANDBOOK["trust"],
                snippet="(redacted — see line)",
            )
        )
    return findings


def rule_http_dynamic_url(script: Script) -> list[Finding]:
    findings = []
    for i, line in enumerate(script.source.splitlines(), start=1):
        if _is_comment(line):
            continue
        m = HTTP_CALL.search(line)
        if not m:
            continue
        # A quoted first argument is a literal URL — fine. Anything else means the
        # URL is built from a variable/expression that could carry untrusted input.
        if m.group(2) in ("'", '"'):
            continue
        findings.append(
            Finding(
                rule="AE009",
                severity=Severity.MEDIUM,
                path=script.path,
                line=i,
                message=(
                    "HttpService request with a non-literal URL. If any part of that URL "
                    "comes from players, remotes, or stored data, validate and allowlist it "
                    "— never build an outbound request from untrusted input."
                ),
                handbook=HANDBOOK["remotes"],
                snippet=line.strip(),
            )
        )
    return findings


def rule_name_authorization(script: Script) -> list[Finding]:
    if script.context not in (SERVER, MODULE, UNKNOWN):
        return []
    findings = []
    for i, line in iter_matches(NAME_AUTH, script.source):
        findings.append(
            Finding(
                rule="AE010",
                severity=Severity.MEDIUM,
                path=script.path,
                line=i,
                message=(
                    "Authorization appears to compare a username (.Name). Usernames can be "
                    "changed and later reused by someone else; gate permissions on the stable "
                    "UserId, not the name."
                ),
                handbook=HANDBOOK["remotes"],
                snippet=line,
            )
        )
    return findings


def rule_network_owner(script: Script) -> list[Finding]:
    findings = []
    for i, line in enumerate(script.source.splitlines(), start=1):
        if _is_comment(line):
            continue
        m = NET_OWNER.search(line)
        if not m:
            continue
        arg = m.group(1).strip()
        # nil = server keeps authority (the safe direction). Empty/unclear: skip.
        if arg in ("", "nil"):
            continue
        findings.append(
            Finding(
                rule="AE011",
                severity=Severity.MEDIUM,
                path=script.path,
                line=i,
                message=(
                    "SetNetworkOwner() hands a client physics authority over this part. That "
                    "client's reported position/velocity can no longer be trusted for gameplay "
                    "— keep server authority (nil) for anything that affects the outcome."
                ),
                handbook=HANDBOOK["ownership"],
                snippet=line.strip(),
            )
        )
    return findings


RULES: list[Callable[[Script], list[Finding]]] = [
    rule_unvalidated_remote,
    rule_client_currency,
    rule_loadstring,
    rule_require_id,
    rule_localplayer_on_server,
    rule_filtering_off,
    rule_secret,
    rule_http_dynamic_url,
    rule_name_authorization,
    rule_network_owner,
]


def audit(scripts: list[Script]) -> list[Finding]:
    findings: list[Finding] = []
    for script in scripts:
        for rule in RULES:
            findings.extend(rule(script))
    findings.sort(key=lambda f: (-f.severity, f.path, f.line))
    return findings


# --------------------------------------------------------------------------- #
# Reporting
# --------------------------------------------------------------------------- #

COLORS = {
    Severity.CRITICAL: "\033[1;31m",
    Severity.HIGH: "\033[31m",
    Severity.MEDIUM: "\033[33m",
    Severity.LOW: "\033[36m",
    Severity.INFO: "\033[90m",
}
RESET = "\033[0m"


def report_text(findings: list[Finding], scripts: list[Script], use_color: bool) -> str:
    out: list[str] = []

    def color(sev: Severity, text: str) -> str:
        if not use_color:
            return text
        return f"{COLORS[sev]}{text}{RESET}"

    out.append(f"Scanned {len(scripts)} script(s).")
    if not findings:
        out.append("No findings. (That is not proof of safety — read the handbook's audit checklist.)")
        return "\n".join(out)

    counts: dict[Severity, int] = {}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    summary = ", ".join(
        f"{color(sev, f'{counts[sev]} {sev.label}')}"
        for sev in sorted(counts, reverse=True)
    )
    out.append(f"{len(findings)} finding(s): {summary}\n")

    for f in findings:
        head = color(f.severity, f"[{f.severity.label.upper():8}] {f.rule}")
        out.append(f"{head} {f.path}:{f.line}")
        out.append(f"    {f.message}")
        if f.snippet:
            out.append(f"    > {f.snippet}")
        out.append(f"    fix: {f.handbook}")
        out.append("")
    return "\n".join(out)


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="game-auditor",
        description="Static security auditor for Roblox experiences (defensive, offline).",
    )
    parser.add_argument("path", help="A Rojo source directory, a .luau file, or a .rbxlx/.rbxmx place/model.")
    parser.add_argument("--format", choices=["text", "json"], default="text")
    parser.add_argument("--min-severity", type=severity_from_str, default=Severity.LOW,
                        help="Hide findings below this severity (info/low/medium/high/critical).")
    parser.add_argument("--fail-on", type=severity_from_str, default=Severity.HIGH,
                        help="Exit nonzero if any finding at or above this severity exists.")
    parser.add_argument("--no-color", action="store_true")
    args = parser.parse_args(argv)

    scripts = load_input(args.path)
    findings = [f for f in audit(scripts) if f.severity >= args.min_severity]

    if args.format == "json":
        print(json.dumps({
            "scanned": len(scripts),
            "findings": [f.to_dict() for f in findings],
        }, indent=2))
    else:
        use_color = (not args.no_color) and sys.stdout.isatty()
        print(report_text(findings, scripts, use_color))

    worst = max((f.severity for f in findings), default=Severity.INFO)
    return 1 if worst >= args.fail_on else 0


if __name__ == "__main__":
    sys.exit(main())
