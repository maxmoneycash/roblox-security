# 5. The anti-cheat landscape: executors, Hyperion, and honest limits

This chapter exists to kill two expensive misconceptions: that Roblox's anti-cheat
is *yours* to rely on, and that you should build a client-side one of your own.
Both waste effort that belongs on [server authority](00-threat-model.md).

It is written at the level of *what exists and what it means for you*. It is not a
guide to building or bypassing anything — that line is the project's
[scope](../../SECURITY.md), and more importantly, the bypass battle is not a battle
you are in.

## What a script executor is

Everything in the [taxonomy](01-exploit-taxonomy.md) that starts "the attacker runs
a script on their client" assumes a **script executor**: a program that gives the
exploiter a Luau execution context *inside their own Roblox client process*, with
elevated capabilities your game's `LocalScript`s don't have — reading the whole
client replica, calling any remote, hooking client-side functions, inspecting
client memory and bytecode.

Historically, executors achieved that the way lots of game cheats do: by
**injecting a DLL into the client process** on Windows and hooking the Luau virtual
machine, so the cheat's code runs with access to the VM's state. "DLL injection
into Roblox" is this — a client-process-tampering technique, not a network or
server attack. It has never been able to execute code on your server, because
there is no server-side injection surface; the datacenter runs your logic, not
theirs. That invariant is the whole reason server authority works.

## Hyperion (Byfron): what changed in 2023

In 2023 Roblox acquired **Byfron** and integrated its technology as **Hyperion**,
a user-mode anti-tamper layer on the Windows client. Conceptually — and this is the
public, high-level shape, not an internals manual — it does what commercial
anti-tamper does: packs and obfuscates the client, runs integrity checks that
notice when client code or memory has been modified, resists debugging, and detects
injected modules. And it updates continuously, so any given bypass has a short
shelf life.

The effect was dramatic: the previous generation of DLL-injection executors largely
stopped working on the Windows client, and much of the public "executor scene"
collapsed or moved to a grinding cat-and-mouse against Hyperion. When people talk
about "the latest DLL injection attacks for Roblox," they are talking about
*attempts to get past Hyperion's injection and integrity detection* — the current
front of that arms race.

Here is the part that matters for you: **that arms race is Roblox versus the
exploit developers. You are a spectator, not a combatant.**

## What Hyperion protects — and what it doesn't

Hyperion protects the **integrity of the Roblox client process**. That process is
*Roblox's* asset. Keeping it un-tampered is good for the whole platform, and it
genuinely raises the cost of exploiting your game. But notice what it is *not*:

- It is **not your game's rule enforcer.** It has no idea that `BuyItem` should
  cost 50 coins or that players can't fly in your obby. Your logic's correctness is
  not something a client-integrity system can know or defend.
- It is **not yours to configure, query, or rely on.** You cannot ask it whether a
  player is clean, tune it, or ship it as your mitigation. It is infrastructure
  under Roblox's control, on a release cadence you don't set.
- It is **not total.** Platforms differ (the Windows client is the hardened case;
  other platforms have historically had different protection levels), and any
  anti-tamper system is a moving line, not a wall. New bypasses appear and get
  patched, continuously.

So the correct engineering assumption is unchanged from the pre-Hyperion era, just
with a higher attacker cost:

> **Assume a determined attacker can still run code on *some* clients. Design so
> that it doesn't decide anything that matters.**

## Why you should not build a client-side anti-cheat

The single most common waste of effort in Roblox security is a `LocalScript` that
"detects" speed hacks, checks the player's WalkSpeed, watches for injected globals,
or pops a kick when something looks off. Delete it. Here is why it cannot work:

1. **It runs on the attacker's machine.** Anything on the client can be read,
   disabled, hooked, or lied to by an executor. Your detector is a suggestion, not
   a guard.
2. **It leaks your detection logic.** A client-side detector is readable client code
   (chapter [1-E](01-exploit-taxonomy.md), information disclosure). You are handing
   the attacker your exact thresholds and checks so they can tune right under them.
3. **It creates false confidence.** Teams ship a client "anti-cheat," see the kick
   fire in their own testing, and believe the hole is closed — while the actual
   exploiter, who disabled it first thing, walks through the server remote you never
   validated.

Client-side anti-cheat is theater that costs you real security by displacing the
work that matters.

## Where client-side signals *do* fit

Not "never look at the client" — "never *trust* the client." You can collect
client-side telemetry as **weak, corroborating evidence**, provided you treat it as
forgeable:

- Feed it into the [detections pipeline](06-detection-and-response.md) at **low
  weight**, so it nudges a score but never, by itself, triggers a response.
- Corroborate it with a **server-side** signal before it means anything (a client
  that *reports* normal speed while the server *measures* teleporting is more
  interesting than either alone).
- Never let a client "I'm clean" signal *reduce* suspicion — absence of a forgeable
  signal proves nothing.

The honest framing: client signals can raise an exploiter's cost and catch the lazy
ones, exactly like server-side movement checks do (chapter
[6](06-detection-and-response.md)). They are never authority.

## The takeaways

- **DLL injection / Hyperion bypass is Roblox's fight, not a feature you can add or
  rely on.** Watch it; don't build around it.
- **Hyperion raised the floor, not the ceiling.** Exploitation got more expensive,
  not impossible, and not on every platform.
- **Your anti-cheat is server authority.** Validate remotes
  ([3](03-remote-security.md)), own the economy ([4](04-economy-and-duping.md)),
  treat anomalies as evidence ([6](06-detection-and-response.md)).
- **Don't ship client-side anti-cheat.** It runs on the attacker's computer and
  leaks your own logic.

If you want to understand offense hands-on, do it against a place **you own**, in a
private server, on an account you control — never against a live game or another
creator's work. That boundary is the whole [ethic](../../SECURITY.md) of this repo.
