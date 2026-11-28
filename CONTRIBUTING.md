# Contributing

Thanks for helping make Roblox games harder to exploit. A few things keep this
project useful and keep it from getting pulled.

## The one hard rule: defensive only

This repo is defensive (see [SECURITY.md](SECURITY.md)). Contributions that build
or document offense — executors, anti-cheat bypasses, dupe recipes against games
you don't own, phishing/cookie tooling — will be closed. Explaining a mechanic so
developers can defend against it is welcome; shipping a copy-paste weapon is not.
The line: would this file work as-is to attack a game the author doesn't own? If
yes, it doesn't belong here.

## Good contributions

- **Auditor accuracy.** The highest-leverage contribution. Found a real bug it
  misses, or correct code it flags? Add the smallest handler that shows it to
  `tools/game-auditor/tests/cases/`, mark the line that should be reported with
  `--> AE001` (or leave it unmarked if it should stay silent), and fix the engine
  until `tests/run_cases.py` passes. New rules need the same: a case file, a real
  failure scenario, and a handbook link.
- **Aegis hardening.** Found a validation bypass, a limiter desync, or a leak? A
  failing test in `aegis/tests/spec.luau` plus the fix is ideal.
- **Handbook corrections.** Engine behavior changes. If something here is out of
  date or wrong, a PR with a source (Creator docs, a repro) is very welcome.

## Running the checks locally

```sh
# Aegis unit tests (needs the Luau CLI: https://github.com/luau-lang/luau/releases)
luau aegis/tests/spec.luau

# Auditor tests
python3 tools/game-auditor/tests/run_cases.py
python3 tools/game-auditor/tests/test_inputs.py

# Build the library (needs Rojo: https://rojo.space)
rojo build aegis/default.project.json -o Aegis.rbxm
```

The repo pins its toolchain in `aftman.toml` (`aftman install`): Rojo, Selene,
Wally, Lune, StyLua. Run `selene aegis/src` and `stylua --check aegis` before a PR
if you have them.

## Style

- Luau: `--!strict` where practical, StyLua formatting, descriptive names, and a
  header comment on each module explaining *why* it exists, not just what it does.
- Python: standard library only (the auditor must stay zero-dependency), type
  hints, no network calls.
- Prose: dense and honest. Say what a mitigation does **not** protect against.

## Reporting a security issue in Aegis or the auditor

Please don't open a public issue first — see [SECURITY.md](SECURITY.md) for private
disclosure.
