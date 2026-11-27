<div align="center">

# roblox-security

**The defensive security toolkit and handbook for Roblox creators.**

Secure the game you *own* — validated remotes, a server-side anti-exploit
runtime, a static auditor, and a handbook that explains the engine instead of
reciting folklore.

[![CI](https://img.shields.io/badge/CI-tests%20passing-2ea44f)](.github/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Scope: defensive](https://img.shields.io/badge/scope-defensive%20only-6f42c1)](SECURITY.md)
[![Luau](https://img.shields.io/badge/Luau-tested-00a2ff)](aegis/tests/spec.luau)

</div>

---

Most Roblox "anti-exploit" projects ship a `LocalScript` that checks `WalkSpeed`
and kicks you. That code runs **on the attacker's computer**, where they read it,
disable it, and tune right under its thresholds — and it leaks your detection
logic while it's at it. It is security theater, and it's the single most common
reason a game *feels* protected while an exploiter is quietly draining it through
a remote nobody validated.

This repo is the opposite bet. There is exactly one idea here, applied everywhere:

> ### The client is an input device, not a source of truth.
> Your server is the only thing you control. So that is where the security lives.

Three tools and a handbook, all built on that rule.

---

## What's inside

### 🛡️ [Aegis](aegis/) — the server-side anti-exploit toolkit

A zero-dependency Luau library you add to your experience. It makes the secure
path the easy path: every `RemoteEvent` is validated and rate-limited **before
your handler runs**, movement is sampled server-side, and anomalies become a
decaying evidence score — not a hair-trigger kick.

```lua
local Aegis = require(ReplicatedStorage.Packages.Aegis)
local V = Aegis.Validate
local aegis = Aegis.start({ movement = true }) -- observe-only by default

aegis:guardEvent(Remotes.BuyItem, {
    rate = { ratePerSecond = 4, burst = 6 },
    schema = { V.string({ maxLen = 64 }), V.number({ integer = true, min = 1, max = 99 }) },
    onFire = function(player, itemId, quantity)
        -- itemId is a <=64-char string, quantity an int in [1,99]. Guaranteed.
        -- Negative, NaN, 2^53, tables, wrong arity: all rejected before here.
    end,
})
```

**Install:** Wally, a drag-in `.rbxm`, or Rojo sync — see [aegis/README](aegis/README.md).
**Tested:** `luau aegis/tests/spec.luau` → 87 passing unit tests, no Studio needed.

### 🔎 [game-auditor](tools/game-auditor/) — the static scanner

A zero-dependency Python CLI that reads your Rojo source tree *or* a `.rbxlx`
place file and flags the vuln classes that actually sink games — unvalidated
remotes reaching currency, client-trusted balances, `loadstring`, backdoored
`require(assetId)`, committed secrets — each linked to the handbook fix.

```text
$ python3 tools/game-auditor/audit.py ./src
[CRITICAL] AE001 ServerScriptService/Shop:12
    Server remote handler reaches a state-changing sink (currency, DataStore...)
    with no visible argument validation. The client controls these arguments.
    fix: docs/handbook/03-remote-security.md
```

No install, no account, nothing leaves your machine. Drops into CI (exit code
nonzero on `--fail-on high`).

### 📖 [The handbook](docs/handbook/) — understand the engine, not the folklore

Eight chapters grounded in Roblox's actual replication and execution model, so the
mitigations make sense instead of being cargo-culted:

0. [The threat model](docs/handbook/00-threat-model.md) — what an exploiter can and cannot do
1. [Exploit taxonomy](docs/handbook/01-exploit-taxonomy.md) — every class, mapped to its fix
2. [Client–server trust](docs/handbook/02-client-server-trust.md) — what lives where
3. [Remote security](docs/handbook/03-remote-security.md) — hardening the only airlock
4. [Economy & duping](docs/handbook/04-economy-and-duping.md) — where trust bugs turn into money
5. [The anti-cheat landscape](docs/handbook/05-anticheat-landscape.md) — executors, Hyperion, honest limits
6. [Detection & response](docs/handbook/06-detection-and-response.md) — evidence, not hair-triggers
7. [Scams & social engineering](docs/handbook/07-scams-and-social-engineering.md) — the attacks that skip your code

Plus a one-page [audit checklist](docs/audit-checklist.md) — the "OWASP for Roblox games."

### 🧩 [Forensics](tools/) — inspect files you own

A pointer to [`roblox-extractor`](tools/README.md), a file-level toolkit for
inspecting and rebuilding place/model files **you are authorized to inspect**.

---

## Why this one is different

Most repos in this space are a model file and a copied magnitude check. The depth
here is in the parts everyone else skips:

- **Server authority, not client theater.** Nothing in Aegis runs where the
  attacker can touch it. ([Ch. 5](docs/handbook/05-anticheat-landscape.md) is
  blunt about why client-side anti-cheat can't work.)
- **Honest about Hyperion.** DLL-injection and anti-cheat bypass is *Roblox's*
  fight; you can't rely on it or build it. We say so, and design around it.
- **The bugs are in the details.** `Validate` rejects `NaN`/`inf` because a naive
  range check passes them straight into your economy. `Detections` accumulates
  *decaying evidence* because instant-kick trains exploiters and punishes lag.
  Movement validation ships with the note that it's a *cost, not a wall*, and
  explains network ownership so you know exactly what it proves.
- **Everything is tested and runs.** 87 Luau unit tests + a tested auditor, in CI.

---

## Quick start

```sh
git clone https://github.com/maxmoneycash/roblox-security
cd roblox-security

# 1. Audit your game's source for the common holes
python3 tools/game-auditor/audit.py /path/to/your/rojo/src

# 2. Build Aegis and drop it into Studio (ServerStorage/ReplicatedStorage)
rojo build aegis/default.project.json -o Aegis.rbxm

# 3. Read the two chapters that matter most
open docs/handbook/00-threat-model.md docs/handbook/03-remote-security.md
```

Run Aegis in **observe-only mode** first, read your detection logs for a week,
*then* decide what deserves a response. [Chapter
6](docs/handbook/06-detection-and-response.md) explains why.

---

## Scope & ethics

This project is **defensive**. It helps you secure experiences you own and
understand how exploitation works. It does **not** build or document executors,
anti-cheat bypasses, dupe recipes, or anything for attacking games you don't own.
Full policy in [SECURITY.md](SECURITY.md). If you want to test offense, do it
against a place you own, in a private server, on your own account.

## Contributing

Issues and PRs welcome — new auditor rules, Aegis hardening, handbook corrections.
Keep contributions defensive (see [CONTRIBUTING.md](CONTRIBUTING.md)). Found a
bypass in Aegis or the auditor? [Report it privately](SECURITY.md).

If this saved your game a dupe, **star it** — it's how other creators find it.

## License

[MIT](LICENSE) © Max Mohammadi
