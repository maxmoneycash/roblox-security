# 6. Detection & response: evidence, not hair-triggers

Server authority (chapters [0](00-threat-model.md), [2](02-client-server-trust.md),
[3](03-remote-security.md)) decides what an exploiter is *allowed* to make happen.
Detection is the separate question of what you *do* when a client does something
that should be impossible. It is probabilistic, it is secondary, and it is where
almost every open-source Roblox "anti-cheat" gets the engineering wrong.

This chapter is the reasoning behind
[`Aegis.Detections`](../../aegis/src/Detections.luau). Read the module alongside
it; the two are meant to be faithful to each other.

## The instant-kick mistake

The pattern you will see in nearly every free anti-exploit: one anomalous sample
→ `player:Kick()`. It is wrong twice over.

**It kills real players.** A single movement sample that reads as "teleport" or
"speed" is produced constantly by things that are not cheating: a lag spike that
batches two position updates into one, a legitimate teleporter or launch pad, a
vehicle or conveyor, a frame hitch on a weak device, a player falling off a
ledge. [`MovementMath`](../../aegis/src/MovementMath.luau) is explicit that its
checks are a *cost you impose*, not proof — because network ownership means the
position you are reading is the one the client chose to report (see chapter
[0](00-threat-model.md), "Network ownership"). Any single sample is noise. Kicking
on noise is how you lose your actual playerbase while the cheaters respawn.

**It trains the attacker.** A deterministic, immediate response is a free
oracle. Kick exactly at 2.0× walk speed and the exploiter learns, in one session,
to sit at 1.9×. You have handed them your threshold and taught them to glide
under it. A good detector is *quiet about why it fired* and *not a step function*
the attacker can bisect.

## Evidence that accumulates and decays

`Aegis.Detections` treats each anomaly as a piece of **weighted evidence**, not a
verdict. The model, exactly as implemented:

- Every anomaly is reported with a **severity** — `info`, `low`, `medium`,
  `high`, `critical` — which maps to a **weight** (defaults: `0, 1, 5, 20, 100`).
- Each player carries a running **score**. `report()` adds the weight of the new
  evidence to it.
- The score **decays** continuously (`decayPerSecond`, default `2`). An isolated
  blip climbs a little and then fades to nothing within seconds. A *sustained*
  pattern — the signature of an actual exploit, not a hitch — climbs faster than
  decay can shed it, and keeps climbing.
- **Actions** are attached at score thresholds (`atScore`). When the decayed
  score crosses a threshold upward, that action fires once.

So a lone "speed" reading worth 5 points decays away before it matters. A client
reporting speed every sample stacks `5 + 5 + 5…` against a drain of `2/s` and
crosses into high scores quickly. The score *is* the signal-to-noise filter.

### The lifecycle

1. A detector — [`Movement`](../../aegis/src/Movement.luau),
   [`RemoteGuard`](../../aegis/src/RemoteGuard.luau), or your own code — calls
   `detections:report(player, kind, severity, details)`. Movement emits `speed` /
   `teleport` / `flight`; RemoteGuard emits `remote_flood` (medium) and
   `remote_bad_args` (high) when a client sends traffic its real UI never could.
2. `report()` folds in decay since the last update, adds the weight, tallies the
   per-kind count (for triage), logs a structured record, and calls your
   `onReport` hook.
3. A periodic `tick()` (Aegis runs it once a second) decays every player's score
   and **re-arms** actions with hysteresis: a fired action only re-arms once the
   player drops below *half* its threshold, so someone hovering on the line does
   not thrash the response on and off.
4. When a threshold is crossed, its action runs. By default there are **no
   actions** — Aegis starts observe-only.

## Observe first. Always.

The single most important operational rule: **ship it in observe-only mode.**
`Aegis.start({ movement = true })` with `kickAtScore` left `nil` logs and scores
but never acts. Wire `onReport` to your analytics or an audit DataStore and let it
run against real players for days — ideally weeks — across your real device and
latency mix.

Only then do you know what "normal" looks like: what your p99 legitimate movement
score is, which of your own teleporters you forgot to wrap with
`movement:allowTeleport(player)`, which remotes legitimately burst. You pick
thresholds from *your* data, not from a number someone put in a README. Arm a
response (`kickAtScore = N`) after the data tells you where the honest players top
out, with comfortable headroom above them.

Tuning blind is how you either kick grandma on hotel wifi or set the bar so high
it never fires. The decaying score exists precisely so you can watch it before you
trust it.

## The response ladder

Responses are ordered by how much a false positive costs you. Climb it
deliberately.

| Response | False-positive cost | Use when |
| --- | --- | --- |
| **Log** | ~none | Always. Even armed, keep logging everything. |
| **Flag / shadow** | low | Mark the account for review; quietly cap or sandbox its impact without telling it. |
| **Kick** | medium | Score is high enough that a false positive is a rare annoyance, not a ban. |
| **Ban** | high / sometimes irreversible | Never from one heuristic, never automatically. |

[`Detections.kickAction`](../../aegis/src/Detections.luau) exists for the kick
rung, and note its message is deliberately **generic** ("unexpected activity").
Never tell the player which detector fired, which threshold they hit, or what
value tripped it. That is free tuning information; a real player does not need it
and an exploiter must not have it.

**Banning is a different decision in a different system.** It is high-cost and
often hard to reverse, and a wrongful ban on a paying player is worse than missing
one cheater. Treat a high evidence score as an input to a *review*, not as a ban
trigger. Aggregate scores across sessions in your own storage, look for the
account that is high every single session, and make the irreversible call out of
band — with a human, with the full log, and with an appeal path. `Detections` does
not ban for you on purpose: reporting and banning have different false-positive
economics and must not share a code path.

## Detection complements authority — it never replaces it

Keep the hierarchy straight. If something *matters* — a pickup, a hit, a currency
grant — the fix is to make the **server decide the outcome** (chapters
[2](02-client-server-trust.md), [3](03-remote-security.md)), not to detect that a
client lied about it. Detection is for the behaviors you cannot cheaply make
authoritative — gross movement, remote abuse rate — where the honest goal is to
raise cost and surface the loud offenders, not to prove intent. A speed check does
not stop a careful sub-threshold flyer; server-authoritative objectives make the
flight pointless. Use detection to catch the noisy 95% and to generate the
evidence trail; use authority to make the quiet 5% not matter. See chapter
[5](05-anticheat-landscape.md) for why no client-side or heuristic layer can ever
be the whole answer.

## What to log per detection

Structured, not prose, so you can actually query it when a dupe is live at 3am.
At minimum, per report:

- **`userId`** (not just name — names change) and the display name.
- **`kind`** — `speed`, `teleport`, `remote_bad_args`, etc.
- **`severity`** and the **weight** applied.
- **`score`** after this report (shows trajectory, not just the event).
- **context** — the remote name, the measured vs allowed value, the place/server
  id, a timestamp.
- **session id** — so you can reconstruct one player's whole session and
  distinguish "one bad minute" from "exploiting all night."

Route it through `onReport` to somewhere durable and queryable (an analytics sink,
a dedicated audit DataStore, an external endpoint via `HttpService`). The decision
you will actually make later — ban, patch, ignore — is only as good as the log you
kept.
