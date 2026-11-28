# The Roblox game security checklist

A practical pre-ship (and post-growth) audit. Work top to bottom. Each item links
to the chapter that explains it; `AExxx` tags are
[`game-auditor`](../tools/game-auditor/) rules that can find it for you.

Run the auditor first to get a head start:

```sh
python3 tools/game-auditor/audit.py MyGame.rbxl --surface
```

Then walk the list — the auditor finds patterns, but the judgment calls are yours.

---

## Remotes — the airlock ([ch. 3](handbook/03-remote-security.md))

- [ ] **Every** `RemoteEvent`/`RemoteFunction` handler validates argument types,
      ranges, and arity before using them. `AE001` `AE002`
- [ ] No handler trusts a client-sent **amount, price, or balance** — the server
      computes these. [ch. 4](handbook/04-economy-and-duping.md) `AE001`
- [ ] Numbers are checked for `NaN`/`inf`, not just `> 0` / `< max`. `AE012`
- [ ] Every remote is **rate-limited** per player. Floods are dropped and logged.
- [ ] Sensitive remotes (admin, moderation, economy, team) **authorize the
      caller** separately from validating the arguments — and scope the target.
- [ ] The caller's identity is the engine-supplied `player`, never a client-sent
      `userId`; permissions are gated on the stable `UserId`, not `.Name`. `AE010`
- [ ] No outbound `HttpService` request is built from untrusted input; URLs are
      literal or allowlisted. `AE009`
- [ ] No "god remote" that takes an action name + arbitrary payload. One remote per
      action, each tightly typed.
- [ ] `RemoteFunction`s never block server logic on a client return; rejected calls
      return a safe, generic value and leak no server-only data. `AE021`
- [ ] No handler acts on an Instance or a player the client named without checking
      that the caller owns or may affect it. `AE013` `AE014`
- [ ] No client number is a loop bound, allocation size, or wait duration without
      an upper limit. `AE015`

## Client / server trust ([ch. 2](handbook/02-client-server-trust.md))

- [ ] `FilteringEnabled` is **never** set to false. `AE007`
- [ ] No currency/health/score/hit-registration decided by the client. `AE003` `AE006`
- [ ] No secrets (API keys, webhook URLs, admin lists) in client or replicated
      scripts — the client can read all of it. `AE008`
- [ ] Hidden data (quiz answers, loot rolls, spawn locations) is kept **server-side**
      and only outcomes are revealed; it is not stashed in `ReplicatedStorage`.
- [ ] You are not relying on obfuscated `LocalScript`s for security.

## Economy & persistence ([ch. 4](handbook/04-economy-and-duping.md))

- [ ] No **yield between a check and the mutation it guards** (the re-entrancy dupe),
      or the balance is re-validated after the yield. `AE020`
- [ ] Trades are atomic: all four mutations commit together or none do.
- [ ] `UpdateAsync` (not `SetAsync`) for mutable valuable data.
- [ ] **Session locking** prevents the same profile being written by two servers /
      a fast rejoin.
- [ ] `game:BindToClose` flushes all profiles on shutdown.
- [ ] Saves are debounced/batched — not on a client-triggerable hot path.
- [ ] `MarketplaceService.ProcessReceipt` is **idempotent** (dedupe `PurchaseId`)
      and returns `PurchaseGranted` only after the grant is persisted.
- [ ] One-shot/ordered rewards use a server-issued single-use token
      ([`Aegis.Nonce`](../aegis/src/Nonce.luau)) and re-check the precondition at claim.

## Movement & physics ([ch. 5](handbook/05-anticheat-landscape.md), [6](handbook/06-detection-and-response.md))

- [ ] Movement is sampled **server-side**; anomalies are evidence, not instant kicks.
- [ ] Objectives/pickups/hit-reg that matter are decided by the **server**, not by
      trusting the client's reported position.
- [ ] Legitimate teleports/pads suppress the teleport check (`allowTeleport`) so
      they don't false-positive.
- [ ] `SetNetworkOwner` is only handed to a client for parts whose exact position
      doesn't affect the outcome; gameplay-critical parts stay server-owned. `AE011`

## Supply chain ([ch. 7](handbook/07-scams-and-social-engineering.md))

- [ ] No `require(<assetId>)` of assets you don't own. `AE005`
- [ ] No `loadstring` of external/remote/DataStore data. `AE004`
- [ ] Every imported free model and Studio plugin was vetted (run the auditor on it).

## Detection & response ([ch. 6](handbook/06-detection-and-response.md))

- [ ] Shipped in **observe-only** mode first; thresholds calibrated from real logs.
- [ ] Detections routed to analytics/DataStore with enough context to triage
      (userId, kind, severity, score).
- [ ] Responses never tell the player which detector fired.
- [ ] Bans are a separate, out-of-band, human-reviewed decision — never automatic
      from one heuristic.

## Accounts & operations ([ch. 7](handbook/07-scams-and-social-engineering.md))

- [ ] 2-Step Verification on every account and group with access.
- [ ] Group ranks and in-game admin powers follow least privilege; departed
      collaborators are revoked.
- [ ] Nobody on the team shares a `.ROBLOSECURITY` cookie or runs pasted "console"
      scripts.
- [ ] An in-experience report flow exists for players.

---

> **An empty auditor report and a fully-ticked list are not proof of safety.** They
> mean you closed the known classes. Keep the [one
> rule](handbook/00-threat-model.md) in mind for everything new you build: the
> client is an input device, not a source of truth.
