#!/usr/bin/env python3
"""
Rebuild the demo place and the XML fixture from tests/cases (needs Rojo).

    python3 tests/build_demo.py

The demo place is the same code as the regression cases with the `--> AE001`
expectation markers removed, so scanning it looks like scanning a real game.
"""
import os
import re
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
MARK = re.compile(r"\s*-->\s*(?:AE\d{3}[ ,]*)+\s*$", re.M)


def main() -> int:
    with tempfile.TemporaryDirectory() as tmp:
        dst = os.path.join(tmp, "cases")
        shutil.copytree(os.path.join(HERE, "cases"), dst)
        for dirpath, _, names in os.walk(dst):
            for name in names:
                path = os.path.join(dirpath, name)
                with open(path, encoding="utf-8") as fh:
                    text = fh.read()
                with open(path, "w", encoding="utf-8") as fh:
                    fh.write(MARK.sub("", text))
        shutil.copy(os.path.join(HERE, "demo.project.json"), os.path.join(tmp, "demo.project.json"))
        for out in (os.path.join(ROOT, "examples", "vulnerable-place.rbxl"),
                    os.path.join(HERE, "fixtures", "place.rbxlx")):
            os.makedirs(os.path.dirname(out), exist_ok=True)
            subprocess.run(["rojo", "build", os.path.join(tmp, "demo.project.json"), "-o", out], check=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
