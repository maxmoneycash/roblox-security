<p align="center">
  <img src="assets/banner.svg" alt="roblox-security: security tooling for Roblox creators" width="100%">
</p>

<p align="center">
  <a href="https://github.com/maxmoneycash/roblox-security/actions/workflows/ci.yml"><img src="https://github.com/maxmoneycash/roblox-security/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <img src="https://img.shields.io/badge/tests-142%20passing-3FB950" alt="tests">
  <img src="https://img.shields.io/badge/dependencies-0-FF5A4D" alt="zero dependencies">
  <img src="https://img.shields.io/badge/license-MIT-2D7FF9" alt="MIT">
  <img src="https://img.shields.io/badge/scope-defensive%20only-FF5A4D" alt="defensive only">
</p>

<p align="center">
  <b>Find out what an exploiter can do to your Roblox game, from the place file you already have.</b>
</p>

---

## Scan your game in one command

```sh
git clone https://github.com/maxmoneycash/roblox-security
python3 roblox-security/tools/game-auditor/audit.py MyGame.rbxl
```

No Rojo, no Studio plugin, no account, no dependencies. It reads the binary `.rbxl`
Studio saves, finds every remote a client can fire, and follows each
client-controlled argument to whatever it reaches:

```console
CRITICAL AE001  Unvalidated remote argument reaches a sensitive sink
  ServerScriptService/Game/calls:8   remote: Claim   argument: amount
      8 |  player.leaderstats.Gems.Value += amount
  Client-controlled `amount` flows into `player.leaderstats.Gems.Value += ...` and nothing
  validates it first. The client decides this value. (Reached from the `Claim` remote through
  `grant()` at ServerScriptService/Game/calls:11.)

MEDIUM   AE012  Numeric guard does not reject NaN
  ServerScriptService/Game/economy:20   remote: Buy   argument: qty
     19 |  if typeof(qty) ~= "number" or qty <= 0 or qty > 99 then return end   <-- this guard does not reject NaN
     20 |  player.leaderstats.Coins.Value -= item.Price * qty
  `qty` passes the range check on line 19 when it is NaN (every comparison with NaN is false,
  so a reject-style guard lets it through), then is used in an economy write.

MEDIUM   AE020  Check-then-act across a yield
  ServerScriptService/Game/calls:44
     42 |  if data.coins < cost then return false end   <-- checked here
     43 |  Economy:SaveAsync(player)   <-- yields here
     44 |  data.coins -= cost
  A second call can run during the yield and pass the same check against the old value.
```

That is real output from the vulnerable demo place in this repo
(`tools/game-auditor/examples/vulnerable-place.rbxl`). Try it before pointing it at
your own game.

### What makes it more than a keyword search

- **It parses Luau and tracks data flow.** Each finding names the exact argument,
  the exact sink line, and the guard that was missing or insufficient. It follows
  values into other functions and across `require`d modules.
- **It knows what counts as validation.** `typeof` checks, range checks, allowlist
  lookups, pattern matches, `x ~= x`. It also knows what does not: a type check on a
  table says nothing about its fields, and a `: number` annotation is not enforced
  at runtime.
- **It catches the subtle ones.** The `NaN` that walks through `if qty <= 0 then
  return end`. The double-spend when a handler yields between checking a balance and
  debiting it. The handler that destroys whatever Instance the client hands it.
- **It stays quiet on good code.** It was tuned against four real game codebases
  (1,100+ scripts, 41 remote handlers) until correctly validated handlers produced
  no findings. A 450-script project scans in about 3 seconds.

`--surface` prints every remote in the game with the status of each argument.
`--suggest` prints the validation schema to fix each one. Full docs:
[tools/game-auditor](tools/game-auditor/).

### On every pull request

```yaml
- uses: actions/checkout@v4
- uses: maxmoneycash/roblox-security@main
  with:
    path: src
```

Findings show up in the Security tab and as annotations on the changed lines.

---

## The rest of the toolkit

### Aegis: fix what the auditor finds

A zero-dependency server-side Luau library. Every remote is rate-limited and
validated **before your handler runs**, so the bugs above cannot be written by
accident.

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

It also samples movement server-side and turns anomalies into a decaying evidence
score rather than an instant kick. 87 unit tests run without Studio. Install with
Wally, a drag-in `.rbxm`, or Rojo: [aegis/README](aegis/README.md).

### The handbook: why the findings matter

Eight chapters grounded in how Roblox actually replicates and executes, so the
fixes make sense instead of being copied on faith. Every auditor finding links to
the chapter that explains it.

| # | Chapter | In one line |
|:-:|---|---|
| 0 | [Threat model](docs/handbook/00-threat-model.md) | What an exploiter can and cannot do, from first principles. |
| 1 | [Exploit taxonomy](docs/handbook/01-exploit-taxonomy.md) | Every class you will meet, mapped to its fix. |
| 2 | [Client-server trust](docs/handbook/02-client-server-trust.md) | What may live where, and the bugs from getting it wrong. |
| 3 | [Remote security](docs/handbook/03-remote-security.md) | Hardening the only client-to-server airlock. |
| 4 | [Economy and duping](docs/handbook/04-economy-and-duping.md) | Where trust bugs turn into money. |
| 5 | [Anti-cheat landscape](docs/handbook/05-anticheat-landscape.md) | Executors, Hyperion, and why client-side anti-cheat cannot work. |
| 6 | [Detection and response](docs/handbook/06-detection-and-response.md) | Evidence, not hair-triggers. |
| 7 | [Scams and social engineering](docs/handbook/07-scams-and-social-engineering.md) | The attacks that skip your code. |

Plus a one-page [audit checklist](docs/audit-checklist.md).

### How a request should flow

Every finding is a place this diagram was skipped.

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

## What this cannot do

A clean auditor report means the known patterns are absent. It is not proof that a
game is secure: static analysis cannot see whether a given player *should* be
allowed to do something, and it does not find handlers registered through
networking libraries it does not recognise. The
[limits are documented](tools/game-auditor/README.md#honest-limits) rather than
hidden.

## Scope

This project is defensive. It is for securing experiences you own. It does not
contain, and will not accept, executors, anti-cheat bypasses, or tooling for
attacking games that are not yours. See [SECURITY.md](SECURITY.md).

## Who made this

I build Roblox games, and I built this to check my own. The auditor exists because
I wanted to see every remote in a place file and know which ones would hold up.

— **Max Mohammadi**

## Contributing

The most useful contribution is a handler the auditor gets wrong: a real bug it
misses, or correct code it flags. Add it to `tools/game-auditor/tests/cases/` with
the expected marker and open a PR. See [CONTRIBUTING.md](CONTRIBUTING.md).

---

<sub>MIT © Max Mohammadi &nbsp;•&nbsp; Not affiliated with, endorsed by, or sponsored by Roblox Corporation. "Roblox" is a trademark of Roblox Corporation, used here only to describe the platform this toolkit works with.</sub>
