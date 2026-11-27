# Scope, ethics, and disclosure

This project is **defensive**. It exists to help Roblox creators secure the
experiences they own and operate, and to help the ecosystem reason clearly about
how exploitation actually works. Everything here is written from the position of
the person defending a game, not attacking one.

## What this project is

- A library (`aegis/`) you add to **your own** experience to validate replicated
  traffic, enforce server authority, and turn anomalies into decisions.
- A static auditor (`tools/game-auditor/`) you run against **your own** Rojo
  source tree or place file to find insecure patterns before an exploiter does.
- A handbook (`docs/handbook/`) that explains the threat model at the level of
  the engine's actual replication and execution model, so the mitigations make
  sense instead of being cargo-culted.
- Forensics for files **you are authorized to inspect** (your own places, your
  own models, Creator Store assets whose license permits it).

## What this project is not, and will not become

We do not build, host, or document working offensive tooling. Specifically, out
of scope and not accepted as contributions:

- Executors, DLL injectors, or any anti-cheat (Hyperion/Byfron) bypass.
- Script hubs, aimbots, fly/noclip/speed cheats, or "universal" exploit scripts.
- Asset/source rippers aimed at games you do not own or are not licensed to copy.
- Account-theft, phishing, cookie-logging, or "free Robux" tooling.
- Step-by-step instructions for attacking a specific live experience.

The handbook describes attacker **classes and mechanics** because you cannot
defend against what you refuse to understand — but it stops at the line where
explanation would become a copy-paste weapon. If you want to test offense, do it
against a place **you own**, in a private server, on an account you control.

## Reporting a vulnerability in this project

If you find a security issue in Aegis or the auditor (for example, a validation
bypass, a rate-limiter desync, or a false "safe" result), please do not open a
public issue first. Email the maintainer or open a **private** GitHub security
advisory. Include a minimal reproduction and the engine behavior you relied on.
We aim to acknowledge within 72 hours.

## A note on responsible defense

Server authority is the only thing you fully control. Treat every mitigation in
this repo as raising cost and visibility for an attacker, not as an impassable
wall. The handbook is explicit about which guarantees are real and which are
merely friction. Do not ship a feature believing it is unbreakable because a
tool in here watches it.
