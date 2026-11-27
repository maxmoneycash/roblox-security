# 0. The threat model: what an exploiter can and cannot do

Most Roblox "security" advice is a pile of tips with no model behind it, so it
ages badly and contradicts itself. This handbook starts from the engine's actual
execution and replication model, because every correct mitigation falls out of it
and every snake-oil one dies against it.

If you internalize one page, make it this one.

## The two machines

A running Roblox experience is **one authoritative server** and **N untrusted
clients**. They each hold a copy of the DataModel (the `game` tree), but the
copies are not equal:

- The **server** is the source of truth. It runs `Script`s (and `Script`s with
  `RunContext = Server`). It owns `ServerScriptService`, `ServerStorage`, and the
  real values of everything that matters.
- Each **client** holds a *filtered replica*. It runs `LocalScript`s (and
  `Script`s with `RunContext = Client`). It receives only what the server
  replicates to it, and its changes to that replica do **not** flow back to the
  server or to other clients — except through the one sanctioned channel.

That channel is **RemoteEvents and RemoteFunctions**. This is the entire
client→server attack surface for game logic. Historically this filtering was the
`FilteringEnabled` toggle; it is now mandatory and always on. A script that sets
`FilteringEnabled = false` (auditor rule **AE007**) is trying to turn the whole
security model off.

## What "an exploiter" actually is

An exploiter runs a **script executor**: a program that injects a Luau execution
context into *their own* Roblox client process. That is the whole trick, and it
defines the entire boundary of what they can do. Inside their client they get a
scripting environment with elevated capabilities. From there they can:

- **Fire any RemoteEvent/RemoteFunction with any arguments, at any rate, in any
  order.** Your UI is irrelevant; they call the remote directly. The argument
  that your button "could only ever send as 1–99" can arrive as `-1`, `"a"`,
  `2^53`, `NaN`, a table, or nothing.
- **Read everything the server replicated to that client.** Anything you "hid" in
  `ReplicatedStorage`, in a `LocalScript`, in a client-side ModuleScript, or in an
  object streamed to them is readable. Client bytecode can be inspected. There is
  no client-side secret.
- **Modify their own client freely.** Local physics, camera, their character's
  reported position, local UI, local variables. They can walk through their own
  walls on their own screen. Whether that *matters* depends on whether the server
  believed it.

What they **cannot** do, by construction:

- **Run code on your server.** There is no "server executor." Your server logic
  executes in Roblox's datacenter. The only way they influence it is by sending
  remote calls — which you control the handling of.
- **See or change state the server never sent them.** Loot they haven't been
  granted, another player's inventory the server didn't replicate, a dice roll the
  server kept server-side — none of it is on their machine to touch.

Everything defensive in this repo is a direct consequence of those two lists.
The attacker owns the client; you own the server; the remotes are the airlock.

## Network ownership: why movement is special

There is one important seam. For responsiveness, the physics of a player's **own
character** (and nearby unanchored parts the server assigns them) is simulated on
*their* client and replicated to the server. This is **network ownership**. It is
why your character feels lag-free — and why the position the server reads for a
player is, by default, the position that player's machine *chose to report*.

So a naive speed/teleport hack works by reporting an impossible position, and the
server believes it because the client legitimately owns that simulation. This is
not a bug you can "turn off" without wrecking movement feel. It is why
server-side movement checks (see [Movement](../../aegis/src/MovementMath.luau) and
chapter [6](06-detection-and-response.md)) are a *cost you impose*, not a wall:
you can catch the loud cases and raise the bar, but an attacker who keeps every
reported sample plausible will pass. For anything that must be correct — hit
registration, pickups, currency — the server has to decide the outcome itself
rather than trust where the client said it was.

## Hyperion is not your anti-cheat

Roblox ships a client-integrity system (Byfron, integrated as **Hyperion**) that
fights the executors themselves — anti-tamper, anti-debug, injection detection.
It raised the cost of exploiting enormously. But understand what it protects: the
**integrity of the client process**, which is Roblox's asset, not your game's
rules. You cannot configure it, rely on it, or build your own version of it, and
you should design as if a determined attacker can still run code on *some*
clients (older platforms, new bypasses, the perpetual cat-and-mouse). See chapter
[5](05-anticheat-landscape.md) for the full picture, including where "DLL
injection" actually sits in this fight and why it is Roblox's battle, not a
feature you can add.

Your anti-cheat is **server authority**. Full stop.

## The one rule

> **The client is an input device, not a source of truth.**

Every chapter here is an application of that rule:

- [1. Exploit taxonomy](01-exploit-taxonomy.md) — the concrete classes, mapped to
  the model above.
- [2. Client–server trust](02-client-server-trust.md) — what may live where, and
  the bugs that come from getting it wrong.
- [3. Remote security](03-remote-security.md) — hardening the airlock: validation,
  rate-limiting, authority.
- [4. Economy & duping](04-economy-and-duping.md) — where trust bugs turn into
  money.
- [5. The anti-cheat landscape](05-anticheat-landscape.md) — executors, Hyperion,
  and honest limits.
- [6. Detection & response](06-detection-and-response.md) — evidence, not
  hair-triggers.
- [7. Scams & social engineering](07-scams-and-social-engineering.md) — the
  attacks that skip your code entirely.
