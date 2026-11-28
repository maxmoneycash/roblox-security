#!/usr/bin/env python3
"""
Input-layer tests: the same game must produce the same findings whether it is
read from a source tree, an XML place, or a binary place.

    python3 tests/test_inputs.py
"""

from __future__ import annotations

import collections
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

from gameaudit import inputs  # noqa: E402
from gameaudit.analysis import analyze_project  # noqa: E402
from gameaudit.lexer import tokenize  # noqa: E402

failures = 0
ran = 0


def check(name: str, cond: bool) -> None:
    global failures, ran
    ran += 1
    if not cond:
        failures += 1
        print(f"  NOT OK - {name}")


def rule_counts(scripts):
    return collections.Counter(f.rule for f in analyze_project(scripts).findings)


def main() -> int:
    cases = os.path.join(HERE, "cases")
    binary = os.path.join(ROOT, "examples", "vulnerable-place.rbxl")
    xml = os.path.join(HERE, "fixtures", "place.rbxlx")

    from_dir = inputs.load_directory(cases)
    from_bin = inputs.load_binary(binary)
    from_xml = inputs.load_xml(xml)

    check("directory finds every case file", len(from_dir) == 11)
    check("binary place yields the same number of scripts", len(from_bin) == len(from_dir))
    check("xml place yields the same number of scripts", len(from_xml) == len(from_dir))

    by_name = {s.path.split("/")[-1]: s for s in from_bin}
    check("binary: Script is server context", by_name["economy"].context == inputs.SERVER)
    check("binary: LocalScript is client context", by_name["secrets"].context == inputs.CLIENT)
    check("binary: ModuleScript under ServerScriptService is server", by_name["Wallet"].context == inputs.SERVER)
    check("binary: ancestry path is recovered", by_name["Wallet"].path == "ServerScriptService/Game/crossmodule/Wallet")

    src = {s.path.split("/")[-1].split(".")[0]: s.source for s in from_dir}
    import re
    strip = lambda text: re.sub(r"\s*-->\s*(?:AE\d{3}[ ,]*)+\s*$", "", text, flags=re.M)
    check("binary: script source matches the file it was built from",
          by_name["economy"].source == strip(src["economy"]))

    want = rule_counts(from_dir)
    check("binary place produces identical findings", rule_counts(from_bin) == want)
    check("xml place produces identical findings", rule_counts(from_xml) == want)
    check("cross-module flow works inside a place file", want["AE001"] >= 10)

    # Rojo project awareness: a plain .luau under a server mount is server code.
    with tempfile.TemporaryDirectory() as tmp:
        os.makedirs(os.path.join(tmp, "src", "logic"))
        with open(os.path.join(tmp, "default.project.json"), "w") as fh:
            json.dump({"name": "t", "tree": {"ServerScriptService": {"Logic": {"$path": "src/logic"}}}}, fh)
        with open(os.path.join(tmp, "src", "logic", "Handlers.luau"), "w") as fh:
            fh.write("return {}\n")
        loaded = inputs.load_directory(tmp)
        check("rojo mount maps a module to server context", loaded[0].context == inputs.SERVER)

    # Robustness: garbage and truncated inputs fail cleanly, never crash.
    with tempfile.TemporaryDirectory() as tmp:
        bad = os.path.join(tmp, "bad.rbxl")
        with open(bad, "wb") as fh:
            fh.write(b"not a roblox file")
        try:
            inputs.load_binary(bad)
            check("non-roblox binary is rejected", False)
        except inputs.InputError:
            check("non-roblox binary is rejected", True)

    # Lexer: a multi-megabyte single-line data blob must be linear time.
    blob = "return {" + ",".join('"' + "x" * 40 + '"' for _ in range(60000)) + "}"
    lexed = tokenize(blob)
    check("large single-line data file tokenizes", len(lexed.tokens) > 100000)

    tricky = 'local a = if x then 1 else 2\nif if a then b else c then\n\tprint("--[[ not a comment ]]")\nend\n'
    lexed = tokenize(tricky)
    check("if-expressions do not unbalance blocks", len(lexed.if_expr) == 2 and len(lexed.block_end) == 1)

    # CLI: exit codes and SARIF shape.
    cli = os.path.join(ROOT, "audit.py")
    proc = subprocess.run([sys.executable, cli, binary, "--format", "sarif"], capture_output=True, text=True)
    check("cli exits 1 when high findings exist", proc.returncode == 1)
    sarif = json.loads(proc.stdout)
    results = sarif["runs"][0]["results"]
    check("sarif has results with rule ids and lines",
          bool(results) and all(r["ruleId"].startswith("AE") and r["locations"][0]["physicalLocation"]["region"]["startLine"] >= 1 for r in results))
    with tempfile.TemporaryDirectory() as tmp:
        base = os.path.join(tmp, "baseline.json")
        subprocess.run([sys.executable, cli, binary, "--write-baseline", base], capture_output=True)
        proc = subprocess.run([sys.executable, cli, binary, "--baseline", base], capture_output=True, text=True)
        check("a baseline silences existing findings (exit 0)", proc.returncode == 0)
    proc = subprocess.run([sys.executable, cli, os.path.join(cases, "notcode.server.luau")], capture_output=True, text=True)
    check("cli exits 0 on a clean file", proc.returncode == 0)

    print(f"\ngame-auditor input tests: {ran - failures} passed, {failures} failed")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
