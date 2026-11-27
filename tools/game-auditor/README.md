# game-auditor

A static security auditor for Roblox experiences. It scans your scripts and flags
the vulnerability classes that actually get real games duped, defaced, and drained
— then links each finding to the handbook chapter that explains the fix.

- **Offline and read-only.** It never executes what it scans, sends anything
  anywhere, or needs credentials. Run it on code you own.
- **Zero dependencies.** Python 3.8+ standard library only.
- **CI-ready.** Exits nonzero when a finding meets `--fail-on` (default `high`).

## Usage

```sh
# A Rojo source tree:
python3 tools/game-auditor/audit.py ./src

# A single file:
python3 tools/game-auditor/audit.py ServerScriptService/Shop.server.luau

# A place/model exported as XML (File > Save As > .rbxlx in Studio):
python3 tools/game-auditor/audit.py game.rbxlx

# JSON for tooling, and a stricter gate:
python3 tools/game-auditor/audit.py ./src --format json --fail-on medium
```

Binary `.rbxl`/`.rbxm` can't be read directly — save them as `.rbxlx`/`.rbxmx`, or
point the auditor at your Rojo source (preferred: it's what you edit).

### Flags

| Flag | Default | Meaning |
| --- | --- | --- |
| `--format` | `text` | `text` or `json`. |
| `--min-severity` | `low` | Hide findings below this level. |
| `--fail-on` | `high` | Exit nonzero if any finding at/above this level exists. |
| `--no-color` | off | Disable ANSI color. |

## What it detects

It understands **context** — whether a script runs on the server or the client,
from Rojo filename conventions (`.server.luau`/`.client.luau`, `StarterPlayer…`,
`ServerScriptService…`) or from the `class` + `RunContext` of scripts in an XML
place. That matters: `LocalPlayer` in a client script is normal; in a server
script it's a red flag. Context-free grep tools get this wrong constantly.

| Rule | Severity | What |
| --- | --- | --- |
| **AE001** | critical | Server remote handler reaches a state-changing sink (currency, DataStore, `Instance.new`, `Kick`…) with no visible argument validation. |
| **AE002** | medium | Server remote handler with no visible argument validation. |
| **AE003** | high | Currency / `leaderstats` value written from a **client** script. |
| **AE004** | critical | `loadstring(` — arbitrary code execution. |
| **AE005** | high | `require(<assetId>)` — running code from an asset you don't control. |
| **AE006** | medium | `LocalPlayer` / input API referenced in a **server** script. |
| **AE007** | critical | `FilteringEnabled = false` — the security model turned off. |
| **AE008** | high/critical | Possible hard-coded secret/credential in source (critical if client-side). |
| **AE009** | medium | `HttpService` request to a **non-literal URL** (built from a variable/expression that could carry untrusted input). |
| **AE010** | medium | Authorization by **username** (`.Name == "…"`) instead of the stable `UserId`. |
| **AE011** | medium | `SetNetworkOwner(<player>)` — hands a client physics authority over a part (`nil` keeps server authority). |

Each finding prints the file, line, a short explanation, and a `fix:` pointer into
[`docs/handbook/`](../../docs/handbook/).

## Honest limits

This is a **static** auditor built on pattern analysis, not a prover. It has two
failure modes you should expect:

- **False positives.** A handler that validates in a helper function, or names a
  variable `cash` innocently, may be flagged. Read each finding; the auditor is a
  prompt to think, not a verdict.
- **False negatives.** It cannot follow every dynamic dispatch, `require` chain, or
  cleverly-indirected sink. **An empty report is not proof of safety.** Pair it
  with the [audit checklist](../../docs/audit-checklist.md) and the
  handbook.

New rules are welcome — see [CONTRIBUTING](../../CONTRIBUTING.md). A good rule has a
real failure scenario, a fixture in `examples/`, and a handbook link.

## Tests

```sh
python3 tools/game-auditor/test_audit.py
```

Runs the rule set against the intentionally-vulnerable and the secured fixtures in
[`examples/`](examples/) and checks context inference on both a source tree and an
`.rbxlx` place.
