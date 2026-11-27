# 3. Remote security: hardening the airlock

RemoteEvents and RemoteFunctions are the *entire* client→server surface for game
logic (see the [threat model](00-threat-model.md)). If you get remotes right, most
of the [taxonomy](01-exploit-taxonomy.md) simply has nowhere to land. If you get
them wrong, nothing else you do matters.

Every remote your server listens on should pass three independent checks, in this
order, before a single line of game logic runs:

1. **Budget** — is this caller allowed to call *this often*?
2. **Shape** — are the arguments the right types and ranges?
3. **Right** — is this specific caller allowed to do *this specific thing*?

They are independent because they fail independently. Valid arguments from an
unauthorized caller, or a perfectly authorized caller flooding you, are both
attacks. [`Aegis.RemoteGuard`](../../aegis/src/RemoteGuard.luau) does #1 and #2 for
you and hands #3 to your handler, because only you know your game's rules.

---

## 1. Budget: rate-limit everything

An exploiter fires remotes in a loop. An unbounded handler does unbounded work on
their command — that is both a dupe multiplier (fire the buy 10,000 times before
your DataStore catches up) and a denial-of-service vector (chapter
[1-H](01-exploit-taxonomy.md)).

Rate-limit **per player, per remote**, with a token bucket so a legitimate burst
is fine but a sustained flood is dropped. `RemoteGuard` keys the limiter by
`userId/remoteName`, so one player spamming one remote cannot starve their other
remotes or anyone else's budget. A dropped-for-flooding call is itself reported as
`remote_flood` evidence (chapter [6](06-detection-and-response.md)).

Pick the rate from the *legitimate* maximum. A shop button a human can click maybe
4×/second; a movement ping, more; a "prestige" action, a fraction of one. When in
doubt, start strict and loosen from logs.

## 2. Shape: validate before you trust

The client controls the arguments completely. Declare what you accept, next to the
handler, and reject everything else:

```lua
local Aegis = require(ReplicatedStorage.Packages.Aegis)
local V = Aegis.Validate
local aegis = Aegis.start({})

aegis:guardEvent(Remotes.BuyItem, {
    rate = { ratePerSecond = 4, burst = 6 },
    schema = {
        V.string({ maxLen = 64 }),              -- itemId
        V.number({ integer = true, min = 1, max = 99 }), -- quantity
    },
    onFire = function(player, itemId, quantity)
        -- GUARANTEED: itemId is a <=64-char string, quantity an int in [1,99].
        -- The handler never runs for anything else.
    end,
})
```

What that one `schema` closes off, all of which real games have shipped:

- `quantity = -50` to *gain* money on a "sale" → blocked by `min = 1`.
- `quantity = NaN` to slip past `q > 0 and q < max` → blocked ([`Validate.number`
  rejects `NaN`/`inf`](../../aegis/src/Validate.luau) by default).
- `quantity = 2^53` to overflow a counter → blocked by `max = 99`.
- `itemId = {}` or `itemId = nil` to crash the handler → blocked by `V.string`.
- A 2 MB `itemId` to flood your logs → blocked by `maxLen` (and a default ceiling
  even if you omit it).
- Calling with the wrong number of arguments → blocked (arity is enforced).

**Never** build a single god-remote that takes an action name plus a bag of
arguments (`DoAction:FireServer("buy", {...})`). That collapses every action into
one loosely-typed surface you cannot validate tightly. One remote per action, each
with a precise schema, is both safer and easier to audit (the
[`game-auditor`](../../tools/game-auditor) rule **AE001** keys off exactly this
pattern).

## 3. Right: authorize separately from validating

Validation proves the arguments are *well-formed*. It says nothing about whether
*this player* may do this. These are different questions and need different code:

```lua
aegis:guardEvent(Remotes.PromoteTeammate, {
    rate = { ratePerSecond = 1 },
    schema = { V.number({ integer = true }) }, -- targetUserId
    onFire = function(player, targetUserId)
        -- SHAPE is fine. Now the RIGHT:
        if not Squads.isLeader(player) then return end          -- caller's role
        if not Squads.sameSquad(player, targetUserId) then return end -- scoped target
        if Squads.isPromotionOnCooldown(player) then return end  -- game state
        Squads.promote(targetUserId)
    end,
})
```

Rules for authorization:

- **Never trust a client-sent identity.** The caller is the `player` argument the
  engine gives you, never a `userId` the client passed. If the client sends *who
  they are*, they will send someone else.
- **Scope the target.** "Can promote" is not "can promote *this* player." Check the
  relationship and the state, not just the role.
- **Admin remotes are remotes.** A hidden "admin panel" does not protect the
  `BanPlayer` remote; anyone can fire it. Authorize on the server, maintain the
  admin list server-side, and treat the compromise of an admin account as in-scope
  (chapter [7](07-scams-and-social-engineering.md)).

## RemoteFunctions: prefer not to, and never trust the return

A `RemoteFunction` lets the server **invoke the client and wait for a value**. That
is a trap in two directions:

- **Server → client invoke:** the client can yield forever or raise an error,
  wedging or erroring your server thread. Never block server logic on a value a
  client returns. If you need data *from* a client, have the client `FireServer`
  it and validate it like any other untrusted input — don't `InvokeClient`.
- **Client → server invoke:** fine to use (it's just a request/response remote),
  but a rejected call must still **return a safe, generic value** so the caller
  isn't left yielding, and the return must never leak server-only data to an
  unauthorized caller. `RemoteGuard.func` enforces the shape/rate pipeline and
  returns your `rejectReturn` on rejection.

When a plain `RemoteEvent` will do, use it.

## Replay and ordering: one-shot actions

Some actions are only valid once, or only after a server-side precondition (you
finished the round, you reached the shop, the server rolled your loot). A client
can replay or reorder a bare remote call. Issue a single-use
[nonce](../../aegis/src/Nonce.luau) when the precondition becomes true; require it
on the action; consume it once. Re-check the precondition at consume time anyway —
the nonce proves *order*, not *entitlement*. Full treatment in chapter
[4](04-economy-and-duping.md).

## Handler hygiene

- **Don't let a handler error kill the connection.** `RemoteGuard` runs your
  handler in a protected call and logs failures as *your* bug, not the player's —
  so a malformed input that slips your schema degrades to a logged error, not a
  dead remote for everyone.
- **Bound the work per call.** No unbounded loops, instance spawns, or allocations
  driven by a client-supplied count (validate the count first, then bound it).
- **Fail closed.** On anything unexpected, do nothing and return — never "allow by
  default."

---

## The shape of a secure remote

> **budget → shape → right → bounded, fail-closed work.**

That is the whole chapter. `RemoteGuard` gives you budget and shape as
configuration; you supply right and the work. Run the
[auditor](../../tools/game-auditor) over your source to find the handlers that
still reach a sink with none of this (AE001/AE002), and close them one by one.
