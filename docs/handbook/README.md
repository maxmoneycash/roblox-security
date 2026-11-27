# The Roblox Security Handbook

A defensive security handbook for Roblox creators, grounded in the engine's actual
replication and execution model. Read in order the first time — each chapter builds
on the [threat model](00-threat-model.md).

| # | Chapter | In one line |
| --- | --- | --- |
| 0 | [The threat model](00-threat-model.md) | What an exploiter can and cannot do, from first principles. |
| 1 | [Exploit taxonomy](01-exploit-taxonomy.md) | Every class you'll meet, mapped to its fix and auditor rule. |
| 2 | [Client–server trust](02-client-server-trust.md) | What may live where, and the bugs from getting it wrong. |
| 3 | [Remote security](03-remote-security.md) | Hardening the only client→server airlock: budget, shape, right. |
| 4 | [Economy & duping](04-economy-and-duping.md) | Where trust bugs turn into money, and how dupes actually happen. |
| 5 | [The anti-cheat landscape](05-anticheat-landscape.md) | Executors, Hyperion/DLL injection, and why client anti-cheat can't work. |
| 6 | [Detection & response](06-detection-and-response.md) | Weighted, decaying evidence instead of hair-trigger kicks. |
| 7 | [Scams & social engineering](07-scams-and-social-engineering.md) | The attacks that skip your code and target people. |

Plus the one-page [**audit checklist**](../audit-checklist.md) — run it before you
ship or after you grow.

## The one rule

> **The client is an input device, not a source of truth.**

If you remember nothing else, remember that. Every chapter is an application of it.

## The tools that go with it

- [**Aegis**](../../aegis/) — the server-side library that implements chapters 3 and 6.
- [**game-auditor**](../../tools/game-auditor/) — scans your code for chapters 1–4.
