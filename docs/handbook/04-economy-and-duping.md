# 4. Economy & duping: where trust bugs turn into money

Every other bug in this handbook is a vulnerability. Economy bugs are a
vulnerability *with a payout*. A client-trust flaw in your camera code is
embarrassing; the same flaw in your currency code is a market crash. This is the
chapter where the abstract rule — the client is an input device, not a source of
truth — becomes the difference between a healthy game and a dead one.

The economy is the prime target for three reasons. It is the thing worth
stealing: currency, items, and trades are the stored value of every hour your
players spent. It is **persistent**: a visual exploit lasts one session, a dupe
poisons your DataStore forever. And it is **contagious**: one duper who prints a
billion coins doesn't just cheat themselves — they crater the value of every
legitimate player's balance, which is how dupes kill economies overnight.

Read [0. Threat model](00-threat-model.md) first if you haven't. Everything below
is an application of it.

## The cardinal rule of game economies

> **The server computes every value that matters. The client only ever sends
> intent — never amounts, never prices, never balances.**

A client remote call means "I want to buy the sword," not "give me the sword and
here is how much it costs." The instant a price, a quantity's monetary effect, or
a balance travels *from* the client and your server *uses it*, you have handed the
attacker a writable field in your bank.

## Dupe and theft classes

### Client-set currency (auditor AE003)

The most basic and most common. A `LocalScript` writes `leaderstats.Coins.Value`
directly, or the balance lives in a client-owned value the server reads back.

```lua
-- CLIENT. This is theatre. The exploiter sets this to anything.
player.leaderstats.Coins.Value = 999999
```

Because of filtering, that write doesn't reach the server — *unless* you made the
mistake of reading it back over a remote, or storing the client's reported balance.
Currency is server state. It is written by the server, replicated read-only to the
client for display, and never trusted inbound. See
[2. Client–server trust](02-client-server-trust.md).

### Unvalidated economy remotes (auditor AE001)

A buy/sell/grant handler that trusts its arguments is a money printer. Each of
these is a distinct, real bug:

```lua
-- SERVER. Every argument here is attacker-controlled.
BuyItem.OnServerEvent:Connect(function(player, itemId, quantity, price)
    -- quantity = -5    -> "buying" negative items credits the player
    -- quantity = 2^53  -> integer overflow / absurd grants
    -- quantity = 1.5   -> fractional items, broken invariants
    -- quantity = NaN   -> NaN < budget is false AND NaN > 0 is false; every
    --                     comparison you use to guard passes. Silent poison.
    -- price            -> trusting a client-sent price is self-service discounting
    charge(player, price * quantity)
    grant(player, itemId, quantity)
end)
```

The fixes, in order of importance:

1. **Never accept price or amount from the client.** Look the price up on the
   server from `itemId`. The client sends `itemId` (and maybe a quantity *intent*),
   nothing else.
2. **Validate shape before logic.** `quantity` is an integer in a sane range.
   `itemId` is a known key, not an arbitrary string. Reject `NaN`/`inf`/tables.
   This is exactly what [`Aegis.Validate`](../../aegis/src/Validate.luau) and
   [`Aegis.RemoteGuard`](../../aegis/src/RemoteGuard.luau) exist to make the easy
   path — see [3. Remote security](03-remote-security.md).
3. **Re-derive everything.** `cost = PRICES[itemId] * quantity`, computed
   server-side, after you've confirmed `PRICES[itemId]` exists.

### Race conditions and re-entrancy

This is the class that separates people who understand the engine from people who
copied an anti-exploit model. Luau on the server is **single-threaded** — but it
is also **cooperatively scheduled**, and *any yield interleaves other code*. A
yield is every `task.wait`, every `DataStore` call, every `WaitForChild`, every
`:InvokeServer` round trip, every event your handler awaits. While your handler is
parked at a yield, another handler for the same player runs to completion.

That turns the innocent **check-then-act** pattern into a dupe:

```lua
-- SERVER. Looks correct. Dupes under load.
SpendCoins.OnServerEvent:Connect(function(player, cost)
    local data = getData(player)
    if data.coins < cost then return end     -- CHECK
    grantReward(player)                       -- ...yields (DataStore / remote)...
    data.coins -= cost                        -- ACT, now on stale state
end)
```

Fire this remote twice in the same frame. Call #1 checks (passes), then yields
inside `grantReward`. Call #2 runs, checks the **still-undecremented** balance
(passes), yields. Both eventually debit. The player paid once and got rewarded
twice — or, inverted, duplicated an item by spending a balance that two calls both
believed they had. The client controls the timing precisely; "fire twice fast" is
the entire exploit.

The hazard is **any yield between the decision and the mutation**. Two ways to
close it:

- **Decide and mutate with no yield between them.** Read balance, check, subtract,
  *then* do the slow granting/persistence. The state change is committed before
  any scheduling point.
- **If you must yield first, re-validate after.** Re-read the balance after the
  yield and abort if the world changed. Better, serialize per-player economy
  actions behind a lock so a second call waits rather than racing.

### Trade atomicity

A trade is two debits and two credits that must **all commit or none commit**. The
classic trade dupe is: validate both sides, start moving items, yield partway,
and let one party disconnect or re-fire so items are credited to one side and
never debited from the other. Build trades as a single atomic transaction:
snapshot both inventories, validate the whole swap, then apply all four mutations
with no intervening yield (or behind a lock that holds both players), and persist
the result as one unit. If any precondition fails, apply nothing.

### Rejoin / cross-server dupes (DataStore)

Items are duplicated not just within a server but *across* them, and across
rejoins, when persistence is sloppy. The pitfalls:

- **`SetAsync` vs `UpdateAsync`.** `SetAsync` blindly overwrites — a stale write
  clobbers a newer one. `UpdateAsync` takes a transform function `old -> new`, so
  you make decisions against the *current* stored value and Roblox retries on
  conflict. Use `UpdateAsync` for anything mutable and valuable.
- **No session locking.** If the same profile can be loaded-and-written by two
  servers at once (duplicate join, ghost server, fast rejoin), each saves its own
  view and the later write wins — duping whatever the loser held. A **session
  lock** stamps the profile with an owner + timestamp on load, refuses to load
  elsewhere while held, and releases on save/leave. This is the single most
  important persistence defense; libraries like ProfileService exist precisely to
  get it right, and rolling your own is a classic footgun.
- **"Restore from data loss" dupes.** Reverting a DataStore from a backup to undo
  data loss re-grants whatever was spent or traded after the backup. Treat
  rollbacks as an economy event, not a neutral fix.
- **Not saving on shutdown.** Without `game:BindToClose`, a server that stops
  mid-session loses unsaved progress — and players quickly learn to force the loss
  that benefits them. Flush all profiles in `BindToClose` (with a short wait for
  the async writes).
- **Request budget.** DataStore calls are rate-limited per key and per universe.
  Saving on every coin gain both burns budget and widens the race window. Batch
  writes, debounce saves, and never put a persistence call on a hot path a client
  can trigger at will — that itself becomes a DoS and a dupe window.

### Marketplace `ProcessReceipt`

Robux purchases (developer products) run through `MarketplaceService.ProcessReceipt`,
and it has rules that, ignored, dupe real-money purchases:

- **It must be idempotent.** Roblox *will* call your receipt handler more than
  once for the same `PurchaseId` — on retries, on rejoins, across servers. Record
  processed `PurchaseId`s (in the player's data) and no-op if you've seen it.
- **Grant, confirm its persistence, *then* return `PurchaseGranted`.** The return
  value is your acknowledgement to Roblox that the grant is safely recorded.
  Return `PurchaseGranted` only after the grant is saved; return
  `NotProcessedYet` on any failure so Roblox retries. Get this backwards — grant,
  return granted, *then* try to save and fail — and the player paid for nothing.
- **Never grant-then-save on a hot path.** The grant and its persistence are one
  unit; a yield-and-crash between them is a lost purchase or a double grant.

## Mitigations, mapped to the toolkit

- **Server-authoritative economy.** Balances, prices, and inventories live in
  server state. Clients send intent; the server computes amounts. This alone kills
  AE003 and the price-trust half of AE001.
- **Validated, rate-limited remotes.** Wrap every economy remote with
  [`RemoteGuard`](../../aegis/src/RemoteGuard.luau): a positional
  [`Validate`](../../aegis/src/Validate.luau) schema (integer quantities in range,
  known item keys, no `NaN`) and a tight `rate` budget. A legitimate buy button
  fires a few times a second; a dupe script fires hundreds. Rate limits both blunt
  the race window and make the attempt itself a detection signal (see
  [6. Detection & response](06-detection-and-response.md)).
- **Atomic transactions.** Validate → reserve → commit, with **no yield between
  the decision and the mutation**, or a re-check after any unavoidable yield.
  Serialize per-player economy actions behind a lock so concurrent calls queue
  instead of racing.
- **One-shot claims with [`Aegis.Nonce`](../../aegis/src/Nonce.luau).** For
  rewards gated on a precondition (round won, chest opened, quest completed), the
  *server* issues a single-use nonce the moment the precondition holds, tied to
  the player and purpose. The claim remote requires that nonce, consumes it
  atomically (a replay finds it already burned), and **re-checks the precondition
  at consume time**. The nonce is an unguessable handle, not a cryptographic
  proof — its security is that the server is the only issuer and it burns on first
  use, so don't skip the re-check for anything valuable.
- **Idempotent receipts + session locking** as described above. These are the two
  persistence defenses that turn "we got duped across servers" into "we didn't."

## Dupe post-mortem checklist

When you suspect a live dupe, work the surface in this order:

1. **Freeze the signal.** Identify the duplicated item/currency and find the
   earliest anomalous balances in your logs. If it's bleeding value fast,
   consider disabling the suspect remote/trade path before investigating further.
2. **Which remote?** List every server path that *creates* or *moves* value:
   grants, buys, sells, trades, receipts, admin tools. The dupe is almost always
   one of these, not exotic.
3. **Trust audit.** For each, does any amount/price/balance come from the client?
   (Run [`game-auditor`](../../tools/game-auditor/) — AE001/AE003 point straight at
   these.)
4. **Yield audit.** For each, is there a yield between a check and the mutation it
   guards? Trace every `DataStore`, `wait`, `Invoke`, and awaited event in the
   handler. This is where the subtle dupes live.
5. **Persistence audit.** `SetAsync` where `UpdateAsync` belongs? Session locking
   present? Does `BindToClose` flush? Could two servers hold the same profile?
6. **Receipt audit.** Is `ProcessReceipt` idempotent and persistence-ordered?
7. **Reproduce in a private server** you own, against a test account — never
   against live players — then fix, and treat any ill-gotten gains as a rollback
   event, which is itself an economy change (see restore dupes above).

The economy is the one subsystem where "probably fine" is not good enough, because
the failure mode isn't a crash — it's a quiet, compounding theft you discover from
your charts, weeks late. Build it assuming the client is lying, because it is.

Next: [5. The anti-cheat landscape](05-anticheat-landscape.md).
