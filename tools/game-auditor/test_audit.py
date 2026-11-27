#!/usr/bin/env python3
"""
Tests for game-auditor. Run: python3 -I test_audit.py

Asserts the auditor flags the intentionally-vulnerable fixtures with the right
rules/severities, leaves the Aegis-guarded fixture clean, and parses an .rbxlx
place with correct client/server context inference.
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)  # so `import audit` works under `python3 -I`

import audit  # noqa: E402
EXAMPLES = os.path.join(HERE, "examples")

failures = 0
ran = 0


def check(name: str, cond: bool) -> None:
    global failures, ran
    ran += 1
    if not cond:
        failures += 1
        print(f"  NOT OK - {name}")


def rules_for(findings, path_substr):
    return {f.rule for f in findings if path_substr in f.path}


def main() -> int:
    scripts = audit.load_directory(EXAMPLES)
    findings = audit.audit(scripts)

    # Context inference from filenames.
    by_path = {s.path: s for s in scripts}
    check("server file is SERVER", by_path["GiveCash.server.luau"].context == audit.SERVER)
    check("client file is CLIENT", by_path["Shop.client.luau"].context == audit.CLIENT)

    give = rules_for(findings, "GiveCash.server.luau")
    check("AE001 unvalidated remote->sink", "AE001" in give)
    check("AE004 loadstring", "AE004" in give)
    check("AE006 LocalPlayer on server", "AE006" in give)

    shop = rules_for(findings, "Shop.client.luau")
    check("AE003 client currency write", "AE003" in shop)

    safe = rules_for(findings, "GiveCashSafe.server.luau")
    check("guarded handler produces no findings", safe == set())

    # Severity ordering: criticals come first.
    sevs = [f.severity for f in findings]
    check("findings sorted by severity desc", sevs == sorted(sevs, reverse=True))

    # XML place parsing + context.
    xml_scripts = audit.load_xml(os.path.join(EXAMPLES, "place.rbxlx"))
    ctx = {s.path: s.context for s in xml_scripts}
    check("xml server script context", ctx.get("ServerScriptService/Handler") == audit.SERVER)
    check(
        "xml localscript context",
        ctx.get("StarterPlayer/StarterPlayerScripts/Buy") == audit.CLIENT,
    )
    xml_findings = audit.audit(xml_scripts)
    xml_rules = {f.rule for f in xml_findings}
    check("xml flags server remote (AE001)", "AE001" in xml_rules)
    check("xml flags client currency (AE003)", "AE003" in xml_rules)

    # New rules: HttpService dynamic URL, name-based authz, SetNetworkOwner to client.
    nh = rules_for(findings, "NetAndHttp.server.luau")
    check("AE009 dynamic HttpService URL", "AE009" in nh)
    check("AE010 authorize by username", "AE010" in nh)
    check("AE011 SetNetworkOwner to a client", "AE011" in nh)
    nh_findings = [f for f in findings if "NetAndHttp" in f.path]
    check("safe literal URL and nil owner are NOT flagged (exactly 3)", len(nh_findings) == 3)

    # fail-on behavior: default HIGH should trip on these fixtures.
    worst = max((f.severity for f in findings), default=audit.Severity.INFO)
    check("worst finding is >= HIGH", worst >= audit.Severity.HIGH)

    print(f"\ngame-auditor tests: {ran - failures} passed, {failures} failed")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
