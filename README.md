<p align="center">
  <img src="assets/banner.svg" alt="roblox-security — defensive security toolkit & handbook for Roblox creators" width="100%">
</p>

<p align="center">
  <a href="https://github.com/maxmoneycash/roblox-security/actions/workflows/ci.yml"><img src="https://github.com/maxmoneycash/roblox-security/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <img src="https://img.shields.io/badge/tests-87%20passing-3FB950" alt="tests">
  <img src="https://img.shields.io/badge/dependencies-0-FF5A4D" alt="zero dependencies">
  <img src="https://img.shields.io/badge/license-MIT-2D7FF9" alt="MIT">
  <img src="https://img.shields.io/badge/scope-defensive%20only-FF5A4D" alt="defensive only">
</p>

<p align="center">
  <b>A server-authority anti-exploit library, a static auditor, and a handbook that explains the engine instead of reciting folklore.</b><br>
  <sub>For securing the Roblox experiences you <i>own</i>.</sub>
</p>

---

Most Roblox "anti-exploit" projects ship a `LocalScript` that checks `WalkSpeed` and
kicks you. That code runs **on the attacker's computer** — they read it, disable it,
and tune right under its thresholds, and it leaks your detection logic while it's at
it. It's security theater, and it's the single most common reason a game *feels*
protected while an exploiter quietly drains it through a remote nobody validated.

This repo is the opposite bet. One idea, applied everywhere:

> ### The client is an input device, not a source of truth.
> Your server is the only thing you control, so that's where the security lives.

### How a request should actually flow

Every bug in the [handbook](docs/handbook/) is a place this diagram was skipped.

```mermaid
flowchart LR
  C["Client · untrusted"] -->|"FireServer(args)"| G
  subgraph G["RemoteGuard — the airlock"]
    direction LR
    R1["rate<br/>limit"] --> R2["validate<br/>shape"] --> R3["authorize<br/>your rule"]
  end
  G -->|clean input| H["your handler"]
  H --> S[("server state<br/>source of truth")]
  R1 -.->|flood| D
  R2 -.->|"bad args"| D
  M["Movement<br/>sampling"] -.->|anomaly| D["Detections<br/>decaying evidence"]
  D -.->|"score reached"| A["response · you opt in"]

  style G fill:#121c30,stroke:#FF5A4D,color:#E8EDF7
  style S fill:#FF5A4D,stroke:#B5302A,color:#ffffff
  style D fill:#121c30,stroke:#3FB950,color:#E8EDF7
```

---

## What's inside

### 🛡️ [Aegis](aegis/) — the server-side anti-exploit toolkit

A zero-dependency Luau library you add to your experience. It makes the secure path
the *easy* path: every `RemoteEvent` is validated and rate-limited **before your
handler runs**, movement is sampled server-side, and anomalies become a decaying
evidence score — not a hair-trigger kick.

```lua
local Aegis = require(ReplicatedStorage.Packages.Aegis)
local V = Aegis.Validate
local aegis = Aegis.start({ movement = true }) -- observe-only by default

aegis:guardEvent(Remotes.BuyItem, {
    rate = { ratePerSecond = 4, burst = 6 },
    schema = { V.string({ maxLen = 64 }), V.number({ integer = true, min = 1, max = 99 }) },
    onFire = function(player, itemId, quantity)
        -- itemId is a <=64-char string, quantity an int in [1,99]. Guaranteed.
        -- Negative, NaN, 2^53, tables, wrong arity — all rejected before here.
    end,
})
```

**Install:** Wally, a drag-in `.rbxm`, or Rojo sync — [aegis/README](aegis/README.md).
&nbsp;•&nbsp; **Tested:** `luau aegis/tests/spec.luau` → **87 passing unit tests**, no Studio needed.

### 🔎 [game-auditor](tools/game-auditor/) — the static scanner

A zero-dependency Python CLI that reads your Rojo source tree *or* a `.rbxlx` place
file and flags the vuln classes that actually sink games — unvalidated remotes
reaching currency, client-trusted balances, `loadstring`, backdoored
`require(assetId)`, committed secrets, dynamic `HttpService` URLs, name-based auth,
client network ownership. **11 rules (AE001–AE011)**, each linked to the handbook fix.

```console
$ python3 tools/game-auditor/audit.py ./src
[CRITICAL] AE001  ServerScriptService/Shop:12
    Server remote handler reaches a state-changing sink (currency, DataStore...)
    with no visible argument validation. The client controls these arguments.
    fix: docs/handbook/03-remote-security.md
```

No install, no account, nothing leaves your machine. Drops into CI (nonzero exit on
`--fail-on high`).

### 📖 [The handbook](docs/handbook/) — understand the engine, not the folklore

Eight chapters grounded in Roblox's actual replication and execution model, so the
mitigations make sense instead of being cargo-culted.

| # | Chapter | In one line |
|:-:|---|---|
| 0 | [Threat model](docs/handbook/00-threat-model.md) | What an exploiter can and cannot do, from first principles. |
| 1 | [Exploit taxonomy](docs/handbook/01-exploit-taxonomy.md) | Every class you'll meet, mapped to its fix. |
| 2 | [Client–server trust](docs/handbook/02-client-server-trust.md) | What may live where, and the bugs from getting it wrong. |
| 3 | [Remote security](docs/handbook/03-remote-security.md) | Hardening the only client→server airlock. |
| 4 | [Economy & duping](docs/handbook/04-economy-and-duping.md) | Where trust bugs turn into money. |
| 5 | [Anti-cheat landscape](docs/handbook/05-anticheat-landscape.md) | Executors, Hyperion/DLL injection, and honest limits. |
| 6 | [Detection & response](docs/handbook/06-detection-and-response.md) | Evidence, not hair-triggers. |
| 7 | [Scams & social engineering](docs/handbook/07-scams-and-social-engineering.md) | The attacks that skip your code. |

Plus a one-page [**audit checklist**](docs/audit-checklist.md) — the "OWASP for Roblox games."

---

## Why this one is different

Most repos in this space are a model file and a copied magnitude check. The depth
here is in the parts everyone else skips:

- **Server authority, not client theater.** Nothing in Aegis runs where the attacker
  can touch it. [Chapter 5](docs/handbook/05-anticheat-landscape.md) is blunt about why
  client-side anti-cheat can't work.
- **Honest about Hyperion.** DLL injection and anti-cheat bypass is *Roblox's* fight —
  you can't rely on it or build it. We say so, and design around it.
- **The bugs are in the details.** `Validate` rejects `NaN`/`inf` because a naive range
  check passes them straight into your economy. `Detections` accumulates *decaying
  evidence* because instant-kick trains exploiters and punishes lag. Movement
  validation ships with the note that it's a *cost, not a wall*, and explains network
  ownership so you know exactly what it proves.
- **Everything is tested and runs.** 87 Luau unit tests + a tested auditor, in CI.

---

## Quick start

```sh
git clone https://github.com/maxmoneycash/roblox-security
cd roblox-security

# 1. Audit your game's source for the common holes
python3 tools/game-auditor/audit.py /path/to/your/rojo/src

# 2. Build Aegis and drop it into Studio (ServerStorage / ReplicatedStorage)
rojo build aegis/default.project.json -o Aegis.rbxm

# 3. Read the two chapters that matter most
open docs/handbook/00-threat-model.md docs/handbook/03-remote-security.md
```

Run Aegis in **observe-only mode** first, read your detection logs for a week, *then*
decide what deserves a response. [Chapter 6](docs/handbook/06-detection-and-response.md)
explains why.

---

## Scope & ethics

This project is **defensive**. It helps you secure experiences you own and understand
how exploitation works. It does **not** build or document executors, anti-cheat
bypasses, dupe recipes, or anything for attacking games you don't own. Full policy in
[SECURITY.md](SECURITY.md). If you want to test offense, do it against a place you own,
in a private server, on your own account.

## Who made this

I build Roblox experiences — and I built this to protect my own. `roblox-security` is
the resource I kept looking for and couldn't find: defensive, accurate to how the
engine really replicates and executes, and *actually tested* rather than a model file
copied around Devforum. If it saves your game a dupe, that's the point.

— **Max Mohammadi**

## Contributing

Issues and PRs welcome — new auditor rules, Aegis hardening, handbook corrections. Keep
contributions defensive ([CONTRIBUTING.md](CONTRIBUTING.md)). Found a bypass in Aegis or
the auditor? [Report it privately](SECURITY.md).

If this saved your game a dupe, **★ star it** — it's how other creators find it.

---

<sub>MIT © Max Mohammadi &nbsp;•&nbsp; Not affiliated with, endorsed by, or sponsored by Roblox Corporation. "Roblox" is a trademark of Roblox Corporation; used here only to describe the platform this toolkit defends.</sub>
