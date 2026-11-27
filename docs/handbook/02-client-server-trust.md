# 2. Client–server trust: what lives where, and the bugs from getting it wrong

Chapter [0](00-threat-model.md) gave you the one rule: the client is an input
device, not a source of truth. This chapter is that rule applied to *placement* —
where state, logic, and secrets are allowed to live, and the specific, repeated
bugs that come from putting the wrong thing in the wrong machine.

Almost every "how I duped X" story is, underneath, a placement bug. Someone let
the client decide something the server should have decided, or stored something on
the client that should never have left the server. The taxonomy in chapter
[1](01-exploit-taxonomy.md) names the attacks; this chapter is about not handing
them the opening in the first place.

## The boundary, operationally

Forget diagrams. In terms of where your files actually sit:

- **Server-only, never replicated.** `ServerScriptService` and `ServerStorage`.
  Their contents are *never* sent to any client. This is the only place a secret,
  an authoritative value, or server logic is safe. A `Script` here is the server
  deciding things.
- **Replicated and therefore public.** `ReplicatedStorage`, `StarterGui`,
  `StarterPack`, `StarterPlayerScripts`, `Workspace`, anything streamed to a
  client. The server sends these to the player's machine so their client can use
  them. "Sent to the player's machine" means **the player can read all of it.**
- **Runs on the client.** `LocalScript`s, and `Script`s with
  `RunContext = Client`. These execute inside the untrusted process. Nothing they
  compute is trustworthy, and nothing they contain is hidden.

The crossing between the two machines is RemoteEvents and RemoteFunctions, and
nothing else. Chapter [3](03-remote-security.md) hardens that crossing. This
chapter is about everything on either side of it.

## ReplicatedStorage is not a hiding place

The single most common misconception: that `ReplicatedStorage` is "backstage." It
is the opposite. The name says it — it is *replicated*, i.e. copied to every
client so client code can see it. Putting a config table, a drop-rate table, an
admin list, a webhook URL, or an API key in `ReplicatedStorage` means you have
published it to every player.

If a value must be true and must be unknown to players, it lives in
`ServerStorage` or `ServerScriptService` and is read only by server scripts. If a
value must be true but *may* be known (the price of an item, a cosmetic ID), it
can be replicated — but the server must still be the one that enforces it, because
the client's copy is editable on the client's screen and meaningless to you.

## "Obfuscate the LocalScript" is not security

A recurring request: "can I encrypt / obfuscate my client script so exploiters
can't read my anti-cheat / my remote names / my drop logic?" No, and chasing it
wastes the time you should spend on server authority.

Client scripts are delivered to the client as Luau bytecode. An executor runs in
that same process; it can read what your script reads, call what your script
calls, and dump the constants and remote references your script holds. Obfuscation
raises the effort to *read* the script by minutes, changes nothing about what the
script can be made to *do*, and buys zero server-side protection. Worse, it
convinces you a client-side check is "safe now," which is exactly the false
confidence chapter [0](00-threat-model.md) warns against. This is security through
client obscurity, and the client is the attacker.

The corollary: never put a check *only* on the client and believe it. A
client-side check is a UX nicety (grey out the button, predict the result). The
server must re-decide it. See chapter [6](06-detection-and-response.md) for the
one legitimate use of client-side signals — as low-trust *evidence*, never as a
verdict.

## The core anti-patterns

### Client-authoritative state (currency, health, score, hits)

The defining mistake. The client computes a result and tells the server to record
it.

```lua
-- client, VULNERABLE: the client decides and the server obeys
coinsRemote:FireServer(myCoins + reward)      -- client picks the new balance
hitRemote:FireServer(target, 100)             -- client picks the damage
```

```lua
-- server, CORRECT: the client requests, the server decides
grantRemote.OnServerEvent:Connect(function(player, rewardId)
    local reward = RewardTable[rewardId]       -- server owns the amount
    if reward and Eligibility.check(player, reward) then
        Economy.grant(player, reward.coins)    -- server mutates its own truth
    end
end)
```

The client may *predict* the new coin count for a snappy UI. It may never
*establish* it. Health and hit-detection are the same shape: the client reports
"I shot at this point at this time," and the server — which owns both characters'
authoritative positions — decides whether that hit is possible and how much it
does. Damage economies live in chapter [4](04-economy-and-duping.md).

### Secrets in client or replicated scripts (auditor AE008)

Anything readable by the client is readable by every player: HTTP API keys,
webhook URLs, DataStore "admin passwords," signing strings. A key committed in a
`LocalScript` or a `ReplicatedStorage` ModuleScript is not a secret; it is a
published credential, and committing it to source control publishes it twice.

Keep secrets in server-only scripts, or better in the Creator Hub **Secrets
Store** read via `HttpService`-adjacent secret APIs on the server. If a secret has
ever been committed or shipped client-side, rotate it — it is burned. The auditor
flags likely credentials (rule **AE008**) and rates them *critical* when they
appear in a client context precisely because of this asymmetry.

### A server `Script` that reaches for `LocalPlayer` (auditor AE006)

`Players.LocalPlayer` is nil on the server — there is no "local player" there. A
server script referencing it is one of two bugs, both worth stopping on:

1. **Mislabeled context.** The code was written to run on the client but got
   placed/compiled as a server `Script` (or its `RunContext` is wrong). It will
   silently misbehave.
2. **Client-trust confusion.** The author is thinking of "the player" as a single
   trusted entity, which is the mental model that produces client-authoritative
   bugs. On the server there are N players and none of them are trusted; every
   handler must take `player` as an argument and treat it as a suspect.

Auditor rule **AE006** flags this as a design smell, not because the line always
crashes, but because the thinking behind it usually does.

### `FilteringEnabled = false` (auditor AE007)

Turning off server-side filtering means a client's changes to the replicated
DataModel propagate to the server and to everyone else. It deletes the boundary
this entire handbook is built on. It is a critical finding with no legitimate
modern use; the only correct value is the default (on).

### RemoteFunctions that hand server-only data to any caller

A `RemoteFunction` is a question the client can ask the server and get an answer
to. The trap is answering a question you would never answer if you pictured the
caller as hostile:

```lua
-- server, VULNERABLE: any client can read anyone's private data
getInventory.OnServerInvoke = function(player, targetUserId)
    return Inventories[targetUserId]           -- caller chose whose to read
end
```

```lua
-- server, CORRECT: the caller can only ask about themselves, validated
getInventory.OnServerInvoke = function(player, _unused)
    return Inventories[player.UserId].public   -- server picks the subject + scope
end
```

Return the minimum. Scope it to the caller. Never let the argument choose *whose*
data comes back, and never return fields the player should not see (another
player's exact position, hidden stats, server internals). Validate the arguments
you do accept with [Aegis.Validate](../../aegis/src/Validate.luau), and wrap the
handler with [Aegis.RemoteGuard](../../aegis/src/RemoteGuard.luau) so arity,
types, and rate are enforced before your logic runs.

## The correct pattern, in one shape

Every interaction that matters follows the same loop:

1. **Server owns the state.** The real value lives server-side and only server
   code mutates it.
2. **Client requests and predicts.** The client fires a remote asking for an
   action, and may optimistically update its own UI so the game feels instant.
3. **Server validates and decides.** The server checks the request against the
   state *it* holds — eligibility, cost, cooldown, possibility — and performs the
   mutation itself.
4. **Server reconciles.** The authoritative result replicates back; the client's
   prediction is corrected if it was wrong.

Client-side prediction exists for *feel*. It never carries authority. If you
delete every `LocalScript` in your game, the rules must still be unbreakable —
that is the test for whether a rule lives on the right machine.

## Where to put X

| Thing | Lives in | Who may change it | Why |
| --- | --- | --- | --- |
| Currency / inventory / stats | `ServerStorage` (+ DataStore) | server only | authoritative value; see ch. [4](04-economy-and-duping.md) |
| Drop rates / loot tables | server-only module | server only | knowing the odds lets a client predict/abuse; keep them unseen |
| API keys / webhooks / signing secrets | Secrets Store or server-only script | server only | anything replicated is public (AE008) |
| Item prices / public config | `ReplicatedStorage` (display) **and** a server copy | server enforces | client may show it; server must enforce it |
| Admin / moderator list | server-only module | server only | a replicated admin list is an exploit target and a roadmap |
| Cosmetic prediction (UI, SFX, muzzle flash) | `LocalScript` | client (cosmetic only) | feel-only; no authority rides on it |
| Remote definitions | `ReplicatedStorage` | n/a | both sides need the reference; the *handling* is what you secure (ch. [3](03-remote-security.md)) |

If you are unsure which row something belongs to, ask: *if a player edited this on
their own machine, would it change the game for anyone but them?* If yes, it is
server state and the client only ever gets to request changes to it.
