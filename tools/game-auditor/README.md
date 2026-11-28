# game-auditor

A static security auditor for Roblox experiences. Point it at a place file and it
tells you which remote arguments an exploiter controls, what each one reaches, and
which line is missing the check.

```sh
python3 tools/game-auditor/audit.py MyGame.rbxl
```

- **Reads what you already have.** Binary `.rbxl`/`.rbxm` (what Studio saves),
  XML `.rbxlx`/`.rbxmx`, or a Rojo source folder. No Rojo, no Studio, no plugins.
- **Offline and read-only.** It never runs the code it scans and never touches the
  network. Python 3.8+, standard library only.
- **Follows the data.** It is not a keyword search. It parses Luau, finds every
  remote handler, and tracks each client-controlled argument through guards,
  assignments, and calls into other functions and other modules.

## Try it in 10 seconds

The repo ships a deliberately vulnerable place:

```console
$ python3 tools/game-auditor/audit.py tools/game-auditor/examples/vulnerable-place.rbxl

game-auditor  11 scripts scanned, 37 remote handlers found

35 finding(s): 14 critical, 7 high, 14 medium

CRITICAL AE001  Unvalidated remote argument reaches a sensitive sink
  ServerScriptService/Game/calls:8   remote: Claim   argument: amount
      8 |  player.leaderstats.Gems.Value += amount
  Client-controlled `amount` flows into `player.leaderstats.Gems.Value += ...` and nothing
  validates it first. The client decides this value. (Reached from the `Claim` remote through
  `grant()` at ServerScriptService/Game/calls:11.)

MEDIUM   AE012  Numeric guard does not reject NaN
  ServerScriptService/Game/economy:20   remote: Buy   argument: qty
     19 |  if typeof(qty) ~= "number" or qty <= 0 or qty > 99 then return end   <-- this guard does not reject NaN
     20 |  player.leaderstats.Coins.Value -= item.Price * qty
  `qty` passes the range check on line 19 when it is NaN (every comparison with NaN is false,
  so a reject-style guard lets it through), then is used in
  `player.leaderstats.Coins.Value -= ...`. Add `qty ~= qty` to the rejection, or check
  `math.floor(qty) == qty`.

MEDIUM   AE020  Check-then-act across a yield
  ServerScriptService/Game/calls:44
     42 |  if data.coins < cost then return false end   <-- checked here
     43 |  Economy:SaveAsync(player)   <-- yields here
     44 |  data.coins -= cost
  `data.coins` is checked on line 42, the thread yields at `SaveAsync` on line 43, and only
  then is `data.coins` changed. A second call can run during the yield and pass the same check
  against the old value.
```

(Output trimmed. Each finding also links to the handbook chapter that explains the fix.)

## See your whole remote attack surface

`--surface` lists every server remote handler and the state of each argument:

```console
$ python3 tools/game-auditor/audit.py MyGame.rbxl --surface

Remote attack surface
  Spawn                        count[!!]
      ServerScriptService/Game/abuse:8
  SpawnSafe                    count[ok]
      ServerScriptService/Game/abuse:16
  Shout                        text[!!]
      ServerScriptService/Game/abuse:31
  LoadSafe                     slot[ok]
      ServerScriptService/Game/abuse:41
  ok = validated   ?? = used without validation   !! = reaches a sink   -- = unused
```

This alone is worth running: most developers have never seen the complete list of
what a client can call in their game.

## Get the fix, not just the finding

`--suggest` prints an [Aegis](../../aegis/) `RemoteGuard` schema for each flagged
handler, with argument types inferred from annotations and usage:

```lua
aegis:guardEvent(Remotes.Claim, {
    rate = { ratePerSecond = 5, burst = 10 },
    schema = {
        V.number({ min = 0, max = 1000 }), -- amount: set the real range; add integer = true for counts
    },
    onFire = function(player, amount)
        -- existing handler body; arguments now have the shapes above
    end,
})
```

It is a starting point. You still choose the real ranges.

## Usage

```sh
python3 audit.py <path> [more paths] [options]
```

| Option | Default | Meaning |
| --- | --- | --- |
| `--surface` | off | List every remote handler and each argument's status. |
| `--suggest` | off | Print a suggested RemoteGuard schema per flagged handler. |
| `--format text\|json\|sarif` | `text` | JSON for tooling, SARIF for GitHub code scanning. |
| `-o FILE` | stdout | Write the report to a file. |
| `--min-severity LEVEL` | `low` | Hide findings below this level (`info` shows everything). |
| `--fail-on LEVEL` | `high` | Exit 1 if a finding at or above this level remains. |
| `--baseline FILE` | | Ignore findings recorded in a baseline. |
| `--write-baseline FILE` | | Record current findings as accepted, exit 0. |
| `--exclude GLOB` | | Skip scripts by path, repeatable (`--exclude '*/Packages/*'`). |
| `--disable RULE` | | Turn a rule off, repeatable (`--disable AE011`). |

**Adopting it on an existing game.** Run `--write-baseline audit-baseline.json`
once, commit the file, and pass `--baseline audit-baseline.json` from then on. Old
findings stay quiet; anything new fails the build.

**Silencing one line.** Add a comment on the line or the line above:

```lua
-- audit-ignore AE001 admin-only test place
player.leaderstats.Cash.Value = amount
```

`-- audit-ignore-file AE018` anywhere in a file silences that rule for the file.

## In CI: findings on your pull requests

```yaml
# .github/workflows/audit.yml
name: Security audit
on: [push, pull_request]
permissions:
  contents: read
  security-events: write
jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: maxmoneycash/roblox-security@main
        with:
          path: src          # your Rojo folder, or a committed .rbxl
          fail-on: high
```

Findings appear in the repository's Security tab and as annotations on the changed
lines of a pull request. (Line annotations need a source folder; inside a place
file a script is addressed by its Instance path, not a file.)

## What it detects

**Remote handler data flow** (server scripts; each finding names the argument and the sink)

| Rule | Severity | What |
| --- | --- | --- |
| AE001 | critical / high | An unvalidated remote argument reaches a sensitive sink: a currency or property write, a DataStore save, `Instance.new`, `require`, or a function that moves value. |
| AE002 | low / info | A remote argument is used with no validation anywhere on its path. |
| AE009 | high / medium | A remote argument steers an outbound HTTP request, teleport, or cross-server message. |
| AE012 | medium | A reject-style numeric guard that `NaN` passes, followed by an economy write. |
| AE013 | high | The server calls a mutating method or writes a property on an Instance the client sent, with no ownership check. |
| AE014 | medium | The client picks the target player and the handler changes them with no authorization check. |
| AE015 | medium | A client number is a loop bound, allocation size, or wait duration with no upper limit. |
| AE016 | medium | Client data is forwarded to other clients unvalidated and unfiltered. |
| AE017 | high / medium | A client value is a DataStore key or a table key in a write. |

**Whole-script rules**

| Rule | Severity | What |
| --- | --- | --- |
| AE003 | medium | A client script writes a `leaderstats` value. |
| AE004 | critical | `loadstring`. |
| AE005 | high | `require(<asset id>)`. |
| AE006 | medium | `LocalPlayer` in a server script. |
| AE007 | critical | `FilteringEnabled = false`. |
| AE008 | critical / high | A hard-coded webhook URL, API token, or credential (critical when the script replicates to clients). |
| AE010 | medium | A permission check that compares a username instead of a `UserId`. |
| AE011 | low | `SetNetworkOwner` to a player. |
| AE018 | critical / medium | Backdoor signatures: computed `require` targets, `getfenv`/`setfenv`, `string.char` byte strings, escape-encoded strings. |
| AE019 | high / medium | Runtime asset loading (`InsertService:LoadAsset`, `GetObjects`). |
| AE020 | medium | A value is checked, the thread yields, then the value is changed (the double-spend race). |
| AE021 | medium | `InvokeClient`: the server waits on a client. |

## How it works

1. **Lexing.** A linear-time Luau tokenizer handles long strings, interpolated
   strings, nested comments, and if-expressions. Rules run on tokens, so text
   inside a string or comment can never trigger one, and a multi-megabyte
   single-line data module is skipped or tokenized in about a second instead of
   hanging a regex.
2. **Handler discovery.** `X.OnServerEvent:Connect(fn)`, `X.OnServerInvoke = fn`,
   handlers passed by name, and Knit-style `function Service.Client:Method(player, ...)`.
   The first parameter is the caller; every other parameter is attacker-controlled.
3. **Flow analysis.** Each tainted value is followed through the handler. The
   engine records the guards it passes (`typeof`, comparisons, allowlist lookups,
   pattern matches, validator calls, `x ~= x`) and distinguishes the cases that
   matter: a type check on a table does not validate its fields; the result of
   `Items[id]` is server data the client merely selected; `x == true` is a boolean,
   not client data; a Luau type annotation is not a runtime check.
4. **Calls.** When a tainted value is passed to a function defined in the same
   file or in a `require`d module in the scan, the analysis continues inside it (up
   to three levels), so a sink two modules away is still reported, with the path.

## Honest limits

- **It is static analysis, not proof.** A clean report means the known patterns
  are absent. It does not mean the game is secure. Pair it with the
  [audit checklist](../../docs/audit-checklist.md).
- **Authorization is mostly invisible to it.** It can see that a value was
  validated; it cannot see whether *this player* should be allowed to do the thing
  at all. Read [chapter 3](../../docs/handbook/03-remote-security.md).
- **Custom networking libraries.** Handlers registered through a wrapper it does
  not recognise (other than Knit) are not found. If `--surface` lists fewer remotes
  than you have, that is why.
- **Dynamic code.** Values routed through tables of functions, metatables, or
  string-keyed dispatch are followed only as far as the name resolves.
- **Guards are trusted by shape.** A call to a function named like a validator
  counts as validation. The tool does not verify that `isValid` is correct.
- **zstd-compressed places** need the `zstd` command, the `zstandard` package, or
  Python 3.14+. LZ4 places (the common case) need nothing.

False positives and missed bugs are both worth an issue. A good report includes
the smallest handler that reproduces it.

## Tests

```sh
python3 tools/game-auditor/tests/run_cases.py     # line-accurate expectations
python3 tools/game-auditor/tests/test_inputs.py   # .rbxl / .rbxlx / folder parity, CLI, SARIF
```

`tests/cases/` is a set of vulnerable and safe handlers with the expected finding
written on each line (`--> AE001`). A line with no marker must stay silent, so the
suite fails on missed bugs and on noise alike. `tests/build_demo.py` rebuilds the
demo place from those cases.
