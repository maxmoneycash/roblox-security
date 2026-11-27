# 7. Scams & social engineering: the attacks that skip your code

Every other chapter assumes the attacker has to go *through* your game — the
remotes, the economy, the replication boundary. This one is about the attacker
who goes *around* it. Server authority is total within the experience and
worthless outside it. If someone talks a player out of their password, or talks
*you* into inserting a backdoored model, no amount of validated remotes helps.

These attacks target people: your players, your staff, and you. They are also,
in aggregate, the most common way a Roblox account or game is actually
compromised — far more than a clever exploit. Treat this chapter as part of the
threat model, not an appendix to it.

## The one rule, restated for humans

> **A secret that leaves the machine that needs it is already burned.**

A password typed into a page that is not Roblox's real login is gone. A
`.ROBLOSECURITY` cookie pasted anywhere is gone. A model inserted without reading
it is running its author's code, not yours. The defenses below are all
applications of keeping secrets and trust where they belong.

---

## Player-targeted scams

### Phishing

Phishing is a fake front end for a real action. The player believes they are
logging in, claiming a reward, or completing a trade; they are actually handing
credentials to an attacker.

The recurring shapes:

- **Fake login pages.** A page that looks like Roblox's sign-in, on a lookalike
  domain (`rblox`, `roblox-login`, a typo'd TLD, a free-host subdomain). The
  player types their password; the attacker captures it. The real site is only
  ever `roblox.com` — the login box should be reached by typing that, not by
  following a link.
- **"Free Robux generators."** There is no generator. The page is one of: a
  credential harvester, a survey-fraud funnel, or a delivery vehicle for a
  cookie-logging script (below). Robux is only ever issued by Roblox itself, in
  exchange for money or through the official DevEx/affiliate flows. "Enter your
  username" or "no password needed, just paste this" is the tell.
- **Fake limited-item / "value" sites** that mirror trading sites to steal logins
  or to anchor a trade scam.

The engineering is social, not technical: urgency ("your account will be
deleted"), scarcity ("limited drop, 2 minutes left"), and authority (fake staff,
fake verified badges).

### Cookie theft and session hijacking

The `.ROBLOSECURITY` cookie is a **session token**: possessing it *is* being
logged in. This is the detail that makes it so dangerous:

- It bypasses the password entirely. The attacker never needs it.
- It bypasses 2-Step Verification. 2SV gates *login*; a stolen live session has
  already passed that gate.
- It can be refreshed/abused before the victim notices, and logging out
  everywhere is the main remediation.

So the single most important thing any player can learn: **never paste your
cookie anywhere, and never run a script someone tells you to paste into the
browser console (the "F12 / inspect element" trick).** Every "paste this to get
Robux / see who viewed your profile / unlock an item" instruction is a
cookie-logger. The browser console runs with your session's full authority; a
pasted line can read the cookie and exfiltrate it in one call. Roblox staff will
never ask for a password, a cookie, or a console script.

### Trades, middlemen, impersonation, "beaming"

- **Trade scams:** last-second item swaps, fake "add the other item and it'll go
  through," overpay/underpay confusion. Mitigation is procedural: confirm the
  exact items at the moment of commit, and distrust any rush.
- **Fake middlemen:** a "trusted MM" who holds both sides and vanishes. Any
  scheme that requires handing your items to a stranger first is the scam.
- **Impersonation:** a fake "admin/staff/mod" DM, a copied profile, a near-match
  username. Verified contact only ever happens through official channels, never a
  DM asking for credentials or a trade.
- **"Beaming"** is the scene's umbrella term for stealing accounts/items at scale,
  usually by combining the above (a phishing link plus a cookie-logger) and then
  liquidating the account. The player-side defense is the same whether the label
  is beaming or anything else: credentials and cookies never leave your machine.

---

## Creator- and developer-targeted attacks

Most Roblox security writing stops at the player. But the highest-leverage social
attack is against the *developer*, because compromising you compromises everyone
who plays your game. This is where to spend real paranoia.

### Backdoored free models and the `require(assetId)` supply chain

The classic Roblox compromise is not an exploit against your running game — it is
code *you* inserted. You grab a free model (a gun kit, an admin system, a map
prop), drop it into your place, and publish. Buried in it is a script that does
one of:

- `require(<assetId>)` — pulls a ModuleScript from an asset the attacker controls
  and runs it in your game, with full server authority. Because it is fetched by
  ID at runtime, the attacker can **swap what that asset returns at any time**:
  benign while you review it, a backdoor the moment your game has players. Your
  place file never changes, so a diff of your source shows nothing. This is a
  live supply-chain dependency on a stranger. The auditor flags it as **AE005**.
- `loadstring(<string>)` — executes a string as code; if that string is fetched
  or obfuscated, it is the same backdoor by another route. Flagged as **AE004**.
  (`loadstring` is disabled by default on the server, but models ship scripts that
  assume or re-enable it, and it is a bright-line smell.)

A typical backdoor, once running on your server, listens on a hidden RemoteEvent
and gives its author in-game admin: spawn items, grant currency, kick/ban, run
arbitrary commands. It is an [admin remote](03-remote-security.md) that *you did
not write and cannot see firing* — the complete inversion of
[client–server trust](02-client-server-trust.md), because now untrusted code is
running on the trusted side.

Defenses:

- **Read what you insert.** Before publishing, run the auditor over the imported
  tree: `python3 tools/game-auditor/audit.py <path-or-place>`. AE004/AE005 fire on
  exactly these patterns. No finding is not a clearance (obfuscation can hide
  intent), but a finding is a stop sign.
- **Prefer source you can read** — a Rojo project, an open repo, a reputable
  package over `wally` — over an opaque `.rbxm` from a model page.
- **Grep your place** for `require(` with a numeric argument, `loadstring`,
  `getfenv`, `HttpService` calls, and `\27`/escape-encoded strings. Any obfuscated
  blob in a "free" model is guilty until proven innocent.

### Malicious Studio plugins

A Studio **plugin runs with full Studio access on your machine**: it can read and
rewrite every script in your open place, insert new ones, call `HttpService` to
exfiltrate your source, and persist itself. A malicious plugin is strictly worse
than a backdoored model, because it can *inject the backdoor into your work
automatically* and re-infect after you clean it.

Defenses: install plugins only from authors you have reason to trust; read
permissions and reviews; be especially wary of a plugin that requests HTTP or
that "optimizes/obfuscates" your scripts (the perfect cover for rewriting them).
After installing anything questionable, audit your place scripts for inserted
`require`/`loadstring`.

### Your toolchain, group, and collaborators

The account and infrastructure around the game are part of its attack surface:

- **Group ranks and in-experience admin are privileges — apply least privilege.**
  An admin command is a RemoteEvent like any other: it must be **authorized and
  validated server-side** (verify the caller's identity/rank on the server, then
  validate every argument — see [chapter 3](03-remote-security.md)). "The button
  is only in the admin UI" is not authorization; the exploiter calls the remote
  directly. A single over-powerful, under-checked admin remote is a game-over bug.
- **2-Step Verification on every account with access** — yours, every
  collaborator's, every alt with edit or group-admin rights. Add an account PIN.
- **Revoke departed collaborators** promptly: team-create access, group ranks,
  API keys, and any shared credentials. Offboarding is a security task.
- **Protect the out-of-band channels.** A compromised Discord with a "post your
  cookie to verify" bot, or a hijacked group-owner account, bypasses the game
  entirely. The same rule applies: credentials and cookies never leave the
  machine that needs them.

---

## Defensive checklists

**For players:**

- Reach Roblox by typing `roblox.com`, never by following a link to "log in."
- There is no free-Robux generator. Every one is a scam or malware.
- Never paste your `.ROBLOSECURITY` cookie anywhere. Never run a console/"inspect
  element" script someone gives you.
- Turn on 2-Step Verification and set an account PIN.
- Distrust urgency, "limited-time" pressure, and anyone claiming to be staff in a
  DM. Staff never ask for your password, cookie, or a script.
- If something feels off after clicking a link, log out of all sessions and change
  your password from the real site.

**For creators:**

- Audit everything you import before publishing: `python3
  tools/game-auditor/audit.py`. Treat AE004/AE005 (loadstring, `require(id)`) as
  stop signs. Prefer readable source over opaque `.rbxm` blobs.
- Vet Studio plugins like you vet dependencies; be wary of HTTP or
  "obfuscate"/"optimize" permissions.
- Authorize and validate admin remotes server-side; never gate privilege by UI.
- Enforce least privilege on group ranks and team-create; offboard promptly.
- 2SV + PIN on every account with any access to the game or group.
- Rotate anything that may have leaked, and assume a committed secret already has.

---

Social attacks are the reminder that security is not only a property of code. You
can get every remote, every DataStore write, and every movement check right, and
still lose the game to a single inserted model or a single phished moderator. The
discipline is the same one the rest of this handbook teaches, pointed at people
instead of packets: **do not let trust cross a boundary it cannot come back
from.**

Back to the [threat model](00-threat-model.md) · the airlock in
[chapter 3](03-remote-security.md) · the tool in
[`tools/game-auditor`](../../tools/game-auditor).
