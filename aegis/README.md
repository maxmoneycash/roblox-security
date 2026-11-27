# Aegis

**Server-authority anti-exploit toolkit for Roblox.**

Aegis is not a client-side "anti-cheat" you drop into `StarterPlayerScripts` and
hope an exploiter doesn't delete. It is a small set of **server-side** primitives
for the only thing you actually control: what your server accepts, how often, and
what it does when the input is impossible.

Three primitives, one controller:

| Module | Does |
| --- | --- |
| **RemoteGuard** | Validates + rate-limits every `RemoteEvent`/`RemoteFunction` **before** your handler runs. |
| **Movement** | Samples characters server-side for speed / teleport / flight anomalies. |
| **Detections** | Turns anomalies into a decaying evidence score — and, only if you opt in, a response. |
| **Validate** | Declarative argument validation (rejects `NaN`/`inf`, enforces arity, shapes, ranges). |
| **RateLimiter** | Token-bucket limiting, keyed per player + remote. |
| **Nonce** | Server-issued, single-use action tokens for replay/ordering protection. |

Zero runtime dependencies. MIT licensed. The *why* behind every design choice is
in the [handbook](../docs/handbook/) — start with the [threat
model](../docs/handbook/00-threat-model.md) and [remote
security](../docs/handbook/03-remote-security.md).

---

## Install

### Option A — Wally (recommended once published)

```toml
# wally.toml
[dependencies]
Aegis = "maxmoneycash/aegis@0.1.0"
```

```sh
wally install
```

Then `require(ReplicatedStorage.Packages.Aegis)` (or wherever your Rojo config
maps `Packages`).

### Option B — Build an `.rbxm` and drag it in

No package manager needed. With [Rojo](https://rojo.space) installed:

```sh
git clone https://github.com/maxmoneycash/roblox-security
cd roblox-security
rojo build aegis/default.project.json -o Aegis.rbxm
```

Drag `Aegis.rbxm` into Studio and drop the `Aegis` ModuleScript somewhere the
**server** can require it (`ServerStorage` or `ReplicatedStorage`).

### Option C — Rojo sync into your project

Point a Rojo project at `aegis/src` and map it to a ModuleScript named `Aegis`,
then `rojo serve` as usual.

> Aegis runs on the **server**. Require it from a `Script` / server context, not a
> `LocalScript`. It deliberately exposes nothing a client should run.

---

## 60-second quick start

```lua
-- ServerScriptService/Security.server.luau
local ReplicatedStorage = game:GetService("ReplicatedStorage")
local Aegis = require(ReplicatedStorage.Packages.Aegis)
local V = Aegis.Validate

-- Start in OBSERVE-ONLY mode: watch movement, log detections, kick nobody.
-- Read your logs for a week, THEN set kickAtScore. (See handbook chapter 6.)
local aegis = Aegis.start({
    movement = true,
    kickAtScore = nil, -- e.g. 120 later, once you've calibrated
})

-- Guard a remote: rate + shape are enforced before onFire ever runs.
aegis:guardEvent(ReplicatedStorage.Remotes.BuyItem, {
    rate = { ratePerSecond = 4, burst = 6 },
    schema = {
        V.string({ maxLen = 64 }),                        -- itemId
        V.number({ integer = true, min = 1, max = 99 }),  -- quantity
    },
    onFire = function(player, itemId, quantity)
        -- itemId is a <=64-char string; quantity is an int in [1,99]. Guaranteed.
        -- Now authorize + do the SERVER-authoritative work (look up the price
        -- server-side; never trust a client amount — handbook chapter 4).
    end,
})
```

---

## API

### `Aegis.start(config?) -> Controller`

| config field | default | meaning |
| --- | --- | --- |
| `movement` | `nil` | `true` / `Movement.Options` to watch movement; `nil`/`false` off. |
| `kickAtScore` | `nil` | Attach a kick action at this evidence score. **`nil` = observe-only.** |
| `kickMessage` | generic | Message shown on kick. Keep it generic — don't reveal the detector. |
| `decayPerSecond` | `2` | Evidence-score decay rate. |
| `weights` | sane | Per-severity score weights (`info/low/medium/high/critical`). |
| `onReport` | `nil` | Callback on every detection — route to your analytics/DataStore. |
| `nonceTtlSeconds` | `30` | Lifetime of issued nonces. |
| `minLogLevel` | `"info"` | `"debug"`/`"info"`/`"warn"`/`"critical"`. |
| `tickSeconds` | `1` | How often scores decay and nonces are swept. |

### `Controller`

- `:guardEvent(remote, options) -> Guard` — guard a `RemoteEvent`.
  `options = { schema: {Check}, onFire: (player, ...) -> (), rate?, name?, detections? }`.
- `:guardFunction(remote, options) -> Guard` — guard a `RemoteFunction`.
  Adds `onInvoke` (returns a value) and `rejectReturn` (returned on rejection).
- `:allowTeleport(player)` — suppress the next legit teleport for a player (call
  right before a server-driven teleport/pad/round warp).
- `:scoreOf(player) -> number` — current evidence score.
- `:stop()` — tear everything down (connections, guards, movement, loop).
- `.detections`, `.nonce`, `.movement` — the underlying instances, for advanced use.

### `Aegis.Validate` (checks)

`number{min,max,integer,allowNaN}`, `string{minLen,maxLen,pattern}`, `boolean`,
`literal(v)`, `enum(set|array)`, `optional(check)`, `union(...)`,
`array(check,{minLen,maxLen})`, `map(keyCheck,valueCheck)`,
`shape({field=check},{strict})`, `instanceOf(className)`, `datatype(typeName)`,
`args({...}) -> (...) -> (ok, err)`.

Each check is a pure `(value) -> (ok, err?)`. `number`/range checks **reject
`NaN` and `inf` by default** — the bug most hand-rolled validators miss.

### Standalone modules

Each primitive is usable on its own (`Aegis.RemoteGuard`, `Aegis.RateLimiter`,
`Aegis.Nonce`, `Aegis.Detections`, `Aegis.Movement`, `Aegis.Log`). See each file's
header comment in [`src/`](src/) for the full contract.

---

## Testing

The dependency-free modules (`Validate`, `RateLimiter`, `Nonce`, `MovementMath`)
have real unit tests that run under the standalone Luau CLI — no Studio needed:

```sh
luau aegis/tests/spec.luau
```

Engine-coupled modules are exercised by the Studio integration script at
[`tests/integration.server.luau`](tests/integration.server.luau).

---

## What Aegis does not do

It does not stop a client from running an executor, read client memory, or detect
injection — that is [Roblox's Hyperion, not
yours](../docs/handbook/05-anticheat-landscape.md). It makes your **server**
refuse to be fooled, which is the part you actually control. Ship it in
observe-only mode first; the handbook explains why and how to calibrate.
